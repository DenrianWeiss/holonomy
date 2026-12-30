// SPDX-License-Identifier: GPL-2.0-only
#include "pty-core.h"

#include <sched.h>
#include <stdlib.h>
#include <string.h>

#define PTY_PAIR_MAGIC 0x50545932u

enum {
    PTY_IN_EOL_F = 0x01u,
    PTY_IN_EOF_F = 0x02u
};

struct pty_siglist {
    int pgid[64];
    int sig[64];
    unsigned n;
};

static void spin_acquire(atomic_flag *f) {
    unsigned spins = 0;
    while (atomic_flag_test_and_set_explicit(f, memory_order_acquire)) {
        if (++spins >= 32) {
            spins = 0;
            sched_yield();
        }
    }
}
static void spin_release(atomic_flag *f) {
    atomic_flag_clear_explicit(f, memory_order_release);
}

static int pty_iscntrl(unsigned char c) {
    return c < 32u || c == 127u;
}
static int pty_iscont(unsigned char c) {
    return (c & 0xc0u) == 0x80u;
}
static int is_canon(const struct pty_pair *p) {
    return (p->tios.c_lflag & PTY_ICANON) && !(p->tios.c_lflag & PTY_EXTPROC);
}
static int flow_stopped(const struct pty_pair *p) {
    return ((p->ix_stopped && (p->tios.c_iflag & PTY_IXON)) != 0) || p->tco_stopped;
}
static int cc_is(const struct pty_pair *p, unsigned idx, unsigned char c) {
    return c != 0 && p->tios.c_cc[idx] == c;
}
static uint32_t baud_rate(uint32_t cflag) {
    uint32_t b = cflag & PTY_CBAUD;
    switch (b) {
    case 0x0000: return 0;
    case 0x0001: return 50;
    case 0x0002: return 75;
    case 0x0003: return 110;
    case 0x0004: return 134;
    case 0x0005: return 150;
    case 0x0006: return 200;
    case 0x0007: return 300;
    case 0x0008: return 600;
    case 0x0009: return 1200;
    case 0x000a: return 1800;
    case 0x000b: return 2400;
    case 0x000c: return 4800;
    case 0x000d: return 9600;
    case 0x000e: return 19200;
    case 0x000f: return 38400;
    case 0x1001: return 57600;
    case 0x1002: return 115200;
    case 0x1003: return 230400;
    case 0x1004: return 460800;
    case 0x1005: return 500000;
    case 0x1006: return 576000;
    case 0x1007: return 921600;
    case 0x1008: return 1000000;
    case 0x1009: return 1152000;
    default: return 38400;
    }
}

void pty_default_termios(struct pty_termios *t) {
    memset(t, 0, sizeof *t);
    t->c_iflag = PTY_ICRNL | PTY_IXON;
    t->c_oflag = PTY_OPOST | PTY_ONLCR;
    // Linux drivers/tty/pty.c unix98_pty_init: c_cflag = B38400 | CS8 | CREAD.
    t->c_cflag = PTY_B38400 | PTY_CS8 | PTY_CREAD;
    t->c_lflag = PTY_ISIG | PTY_ICANON | PTY_ECHO | PTY_ECHOE | PTY_ECHOK |
                 PTY_ECHOCTL | PTY_ECHOKE | PTY_IEXTEN;
    t->c_line = 0;
    t->c_cc[PTY_VINTR] = 3;
    t->c_cc[PTY_VQUIT] = 28;
    t->c_cc[PTY_VERASE] = 127;
    t->c_cc[PTY_VKILL] = 21;
    t->c_cc[PTY_VEOF] = 4;
    t->c_cc[PTY_VTIME] = 0;
    t->c_cc[PTY_VMIN] = 1;
    t->c_cc[PTY_VSWTC] = 0;
    t->c_cc[PTY_VSTART] = 17;
    t->c_cc[PTY_VSTOP] = 19;
    t->c_cc[PTY_VSUSP] = 26;
    t->c_cc[PTY_VEOL] = 0;
    t->c_cc[PTY_VREPRINT] = 18;
    t->c_cc[PTY_VDISCARD] = 15;
    t->c_cc[PTY_VWERASE] = 23;
    t->c_cc[PTY_VLNEXT] = 22;
    t->c_cc[PTY_VEOL2] = 0;
}

static void publish_ready_locked(struct pty_pair *p) {
    unsigned m = 0, s = 0;
    if (p->master_closed || p->slave_hungup) {
        s = PTY_POLLHUP | PTY_POLLIN | PTY_POLLRDNORM;
    } else {
        int avail;
        if (is_canon(p)) {
            avail = p->canon_lines > 0;
        } else {
            unsigned vmin = p->tios.c_cc[PTY_VMIN], vtime = p->tios.c_cc[PTY_VTIME];
            unsigned need = (vmin && !vtime) ? vmin : 1u;
            avail = p->in_count >= need;
        }
        if (avail)
            s |= PTY_POLLIN | PTY_POLLRDNORM;
        if (!flow_stopped(p) && p->out_count < PTY_OUT_BUF_SIZE)
            s |= PTY_POLLOUT | PTY_POLLWRNORM;
    }
    if ((p->pktmode && p->pktstatus) || p->out_count > 0) {
        m |= PTY_POLLIN | PTY_POLLRDNORM;
        if (p->pktmode && p->pktstatus)
            m |= PTY_POLLPRI;
    }
    if (p->slave_closed)
        m |= PTY_POLLHUP;
    if (!p->slave_closed && !p->master_closed && p->in_count < PTY_N_TTY_BUF_SIZE)
        m |= PTY_POLLOUT | PTY_POLLWRNORM;

    atomic_store_explicit(&p->ready_bits[0], m, memory_order_relaxed);
    atomic_store_explicit(&p->ready_bits[1], s, memory_order_relaxed);
    atomic_fetch_add_explicit(&p->ready_seq, 1, memory_order_release);
}

static void notify_pair(struct pty_core *core, struct pty_pair *p) {
    if (core->ops.notify)
        core->ops.notify(core->cb_ctx, p);
}
static void dispatch_sigs(struct pty_core *core, struct pty_siglist *sl) {
    if (core->ops.signal_pgrp) {
        for (unsigned i = 0; i < sl->n; ++i)
            core->ops.signal_pgrp(core->cb_ctx, sl->pgid[i], sl->sig[i]);
    }
    sl->n = 0;
}
static void sig_push(struct pty_pair *p, struct pty_siglist *sl, int sig) {
    p->last_sig = sig;
    if (sl->n < sizeof sl->sig / sizeof sl->sig[0]) {
        sl->pgid[sl->n] = p->fg_pgid;
        sl->sig[sl->n] = sig;
        sl->n++;
    }
}

// Ring primitives. Caller holds p->lock.
static void in_flush_locked(struct pty_pair *p) {
    p->in_head = p->in_tail = p->in_count = 0;
    p->canon_lines = 0;
    p->line_len = 0;
    p->lnext = 0;
    p->erasing = 0;
}
static void out_flush_locked(struct pty_pair *p) {
    p->out_head = p->out_tail = p->out_count = 0;
}
static int in_push_locked(struct pty_pair *p, unsigned char b, unsigned char fl) {
    if (p->in_count >= PTY_N_TTY_BUF_SIZE)
        return -1;
    uint32_t pos = p->in_head;
    p->in_buf[pos] = b;
    p->in_flag[pos] = (uint8_t)fl;
    p->in_head = (pos + 1u) & PTY_N_TTY_MASK;
    p->in_count++;
    if (fl & (PTY_IN_EOL_F | PTY_IN_EOF_F)) {
        p->canon_lines++;
        p->line_len = 0;
    } else {
        p->line_len++;
    }
    return 0;
}
static unsigned char in_pop_front_locked(struct pty_pair *p, unsigned char *fl_out) {
    uint32_t pos = p->in_tail;
    unsigned char b = p->in_buf[pos];
    unsigned char fl = p->in_flag[pos];
    p->in_buf[pos] = 0;
    p->in_flag[pos] = 0;
    p->in_tail = (pos + 1u) & PTY_N_TTY_MASK;
    if (p->in_count)
        p->in_count--;
    if ((fl & (PTY_IN_EOL_F | PTY_IN_EOF_F)) && p->canon_lines)
        p->canon_lines--;
    if (fl_out)
        *fl_out = fl;
    return b;
}
static unsigned char in_pop_back_locked(struct pty_pair *p) {
    uint32_t pos = (p->in_head - 1u) & PTY_N_TTY_MASK;
    unsigned char b = p->in_buf[pos];
    unsigned char fl = p->in_flag[pos];
    p->in_buf[pos] = 0;
    p->in_flag[pos] = 0;
    p->in_head = pos;
    if (p->in_count)
        p->in_count--;
    if (!(fl & (PTY_IN_EOL_F | PTY_IN_EOF_F)) && p->line_len)
        p->line_len--;
    return b;
}
static int out_push_locked(struct pty_pair *p, unsigned char b) {
    if (p->out_count >= PTY_OUT_BUF_SIZE)
        return -1;
    uint32_t pos = p->out_head;
    p->out_buf[pos] = b;
    p->out_head = (pos + 1u) & PTY_OUT_BUF_MASK;
    p->out_count++;
    return 0;
}

// OPOST output of one character, atomic with respect to queue space.
static int process_output_byte(struct pty_pair *p, unsigned char c) {
    unsigned char tmp[8];
    unsigned n = 0;
    uint32_t col = p->column, ccol = p->canon_column;
    uint32_t of = p->tios.c_oflag;
    if (!(of & PTY_OPOST)) {
        tmp[0] = c;
        n = 1;
    } else {
        switch (c) {
        case '\n':
            if (of & PTY_ONLRET)
                col = 0;
            if (of & PTY_ONLCR) {
                ccol = col = 0;
                tmp[0] = '\r';
                tmp[1] = '\n';
                n = 2;
            } else {
                ccol = col;
                tmp[0] = c;
                n = 1;
            }
            break;
        case '\r':
            if ((of & PTY_ONOCR) && col == 0) {
                n = 0;
            } else if (of & PTY_OCRNL) {
                c = '\n';
                if (of & PTY_ONLRET) {
                    ccol = col = 0;
                }
                tmp[0] = c;
                n = 1;
            } else {
                ccol = col = 0;
                tmp[0] = '\r';
                n = 1;
            }
            break;
        case '\t': {
            unsigned spaces = 8u - (col & 7u);
            col += spaces;
            if ((of & PTY_TABDLY) == PTY_XTABS) {
                for (unsigned i = 0; i < spaces; ++i)
                    tmp[i] = ' ';
                n = spaces;
            } else {
                tmp[0] = c;
                n = 1;
            }
            break;
        }
        case '\b':
            if (col > 0)
                col--;
            tmp[0] = c;
            n = 1;
            break;
        default:
            if (!pty_iscntrl(c)) {
                if (of & PTY_OLCUC) {
                    if (c >= 'a' && c <= 'z')
                        c = (unsigned char)(c - 'a' + 'A');
                }
                if (!((p->tios.c_iflag & PTY_IUTF8) && pty_iscont(c)))
                    col++;
            }
            tmp[0] = c;
            n = 1;
            break;
        }
    }
    if (n && p->out_count + n > PTY_OUT_BUF_SIZE)
        return 0;
    for (unsigned i = 0; i < n; ++i)
        out_push_locked(p, tmp[i]);
    p->column = col;
    p->canon_column = ccol;
    return 1;
}
static void echo_char(struct pty_pair *p, unsigned char c) {
    if ((p->tios.c_lflag & PTY_ECHOCTL) && pty_iscntrl(c) && c != '\t') {
        process_output_byte(p, '^');
        process_output_byte(p, (unsigned char)(c ^ 0x40u));
    } else {
        process_output_byte(p, c);
    }
}
static void finish_erasing(struct pty_pair *p) {
    if (p->erasing) {
        process_output_byte(p, '/');
        p->erasing = 0;
    }
}

static void pkt_record(struct pty_pair *p, unsigned bits) {
    if (p->pktmode)
        p->pktstatus |= (uint8_t)bits;
}
static void pkt_replace(struct pty_pair *p, unsigned clear_mask, unsigned bits) {
    if (p->pktmode)
        p->pktstatus = (uint8_t)((p->pktstatus & ~clear_mask) | bits);
}
static void do_start(struct pty_pair *p) {
    if (p->ix_stopped) {
        p->ix_stopped = 0;
        pkt_replace(p, PTY_TIOCPKT_STOP, PTY_TIOCPKT_START);
    }
}
static void do_stop(struct pty_pair *p) {
    if (!p->ix_stopped) {
        p->ix_stopped = 1;
        pkt_replace(p, PTY_TIOCPKT_START, PTY_TIOCPKT_STOP);
    }
}
static void isig_action(struct pty_pair *p, int sig, struct pty_siglist *sl) {
    if (!(p->tios.c_lflag & PTY_NOFLSH)) {
        in_flush_locked(p);
        out_flush_locked(p);
        pkt_record(p, PTY_TIOCPKT_FLUSHREAD);
    }
    sig_push(p, sl, sig);
}

static int is_word_char(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') || c == '_' ||
           (c >= 0xc0u && c <= 0xffu && c != 0xd7u && c != 0xf7u);
}
static unsigned char ring_at_back(const struct pty_pair *p, unsigned back) {
    uint32_t pos = (p->in_head - back - 1u) & PTY_N_TTY_MASK;
    return p->in_buf[pos];
}

// kind: 0 = VERASE, 1 = VKILL, 2 = VWERASE.
static void erase_input(struct pty_pair *p, int kind) {
    uint32_t lflag = p->tios.c_lflag;
    if (!p->line_len)
        return;
    if (kind == 1) {
        if (!(lflag & PTY_ECHO)) {
            while (p->line_len)
                in_pop_back_locked(p);
            return;
        }
        if (!(lflag & PTY_ECHOK) || !(lflag & PTY_ECHOKE) || !(lflag & PTY_ECHOE)) {
            while (p->line_len)
                in_pop_back_locked(p);
            finish_erasing(p);
            echo_char(p, p->tios.c_cc[PTY_VKILL]);
            if (lflag & PTY_ECHOK)
                process_output_byte(p, '\n');
            return;
        }
    }

    int seen_alnums = 0;
    while (p->line_len) {
        unsigned char cbuf[8];
        unsigned cnt = 1;
        if (p->tios.c_iflag & PTY_IUTF8) {
            while (cnt < 4 && cnt < p->line_len &&
                   pty_iscont(ring_at_back(p, cnt - 1u)))
                cnt++;
        }
        unsigned char first = ring_at_back(p, cnt - 1u);
        if (kind == 2) {
            if (is_word_char(first))
                seen_alnums++;
            else if (seen_alnums > 0)
                break;
        }
        for (unsigned i = 0; i < cnt; ++i)
            cbuf[cnt - 1u - i] = in_pop_back_locked(p);

        if (lflag & PTY_ECHO) {
            if (lflag & PTY_ECHOPRT) {
                if (!p->erasing) {
                    process_output_byte(p, '\\');
                    p->erasing = 1;
                }
                for (unsigned i = 0; i < cnt; ++i) {
                    unsigned char ch = cbuf[cnt - 1u - i];
                    if (lflag & PTY_ECHOCTL)
                        echo_char(p, ch);
                    else
                        process_output_byte(p, ch);
                }
            } else if (kind == 0 && !(lflag & PTY_ECHOE)) {
                echo_char(p, p->tios.c_cc[PTY_VERASE]);
            } else if (first == '\t') {
                unsigned num_chars = 0;
                int after_tab = 0;
                for (uint32_t k = 0; k < p->line_len; ++k) {
                    unsigned char rc = ring_at_back(p, k);
                    if (rc == '\t') {
                        after_tab = 1;
                        break;
                    } else if (pty_iscntrl(rc)) {
                        if (lflag & PTY_ECHOCTL)
                            num_chars += 2;
                    } else if (!(p->tios.c_iflag & PTY_IUTF8) || !pty_iscont(rc)) {
                        num_chars++;
                    }
                }
                unsigned cols = num_chars + (after_tab ? 0u : p->canon_column);
                unsigned num_bs = 8u - (cols & 7u);
                for (unsigned i = 0; i < num_bs; ++i)
                    process_output_byte(p, '\b');
            } else {
                unsigned width = pty_iscntrl(first) ? ((lflag & PTY_ECHOCTL) ? 2u : 0u) : 1u;
                for (unsigned i = 0; i < width; ++i) {
                    process_output_byte(p, '\b');
                    process_output_byte(p, ' ');
                    process_output_byte(p, '\b');
                }
            }
        }
        if (kind == 0)
            break;
    }
    if (!p->line_len && (lflag & PTY_ECHO))
        finish_erasing(p);
}

static int is_sig_char(const struct pty_pair *p, unsigned char c, int *sig_out) {
    if (cc_is(p, PTY_VINTR, c)) {
        *sig_out = PTY_SIGINT;
        return 1;
    }
    if (cc_is(p, PTY_VQUIT, c)) {
        *sig_out = PTY_SIGQUIT;
        return 1;
    }
    if (cc_is(p, PTY_VSUSP, c)) {
        *sig_out = PTY_SIGTSTP;
        return 1;
    }
    return 0;
}

// Process one raw byte from master into slave ldisc. Returns 1 if consumed, 0 if full.
static int ldisc_receive_byte(struct pty_pair *p, unsigned char c, struct pty_siglist *sl) {
    uint32_t iflag = p->tios.c_iflag, lflag = p->tios.c_lflag;
    if (iflag & PTY_ISTRIP)
        c &= 0x7fu;
    if ((iflag & PTY_IUCLC) && (lflag & PTY_IEXTEN) && c >= 'A' && c <= 'Z')
        c = (unsigned char)(c - 'A' + 'a');

    if (p->lnext) {
        p->lnext = 0;
        unsigned need = (iflag & PTY_PARMRK) && c == 0xff ? 2u : 1u;
        if (p->in_count + need > PTY_N_TTY_BUF_SIZE)
            return 0;
        if (p->ix_stopped && (iflag & PTY_IXON) && (iflag & PTY_IXANY))
            do_start(p);
        if (lflag & PTY_ECHO) {
            finish_erasing(p);
            if (!p->line_len)
                p->canon_column = p->column;
            echo_char(p, c);
        }
        in_push_locked(p, c, 0);
        if (need == 2)
            in_push_locked(p, c, 0);
        return 1;
    }

    if (lflag & PTY_EXTPROC) {
        if (p->in_count >= PTY_N_TTY_BUF_SIZE)
            return 0;
        in_push_locked(p, c, 0);
        return 1;
    }

    if (iflag & PTY_IXON) {
        if (cc_is(p, PTY_VSTART, c)) {
            do_start(p);
            return 1;
        }
        if (cc_is(p, PTY_VSTOP, c)) {
            do_stop(p);
            return 1;
        }
    }

    int sig = 0;
    if ((lflag & PTY_ISIG) && is_sig_char(p, c, &sig)) {
        if (sl->n >= sizeof sl->sig / sizeof sl->sig[0] - 1)
            return 0;
        isig_action(p, sig, sl);
        if (iflag & PTY_IXON)
            do_start(p);
        if (lflag & PTY_ECHO)
            echo_char(p, c);
        return 1;
    }

    if (p->ix_stopped && (iflag & (PTY_IXON | PTY_IXANY)) == (PTY_IXON | PTY_IXANY))
        do_start(p);

    if (c == '\r') {
        if (iflag & PTY_IGNCR)
            return 1;
        if (iflag & PTY_ICRNL)
            c = '\n';
    } else if (c == '\n' && (iflag & PTY_INLCR)) {
        c = '\r';
    }

    if (is_canon(p)) {
        if (cc_is(p, PTY_VERASE, c) || cc_is(p, PTY_VKILL, c) ||
            ((lflag & PTY_IEXTEN) && cc_is(p, PTY_VWERASE, c))) {
            int kind = cc_is(p, PTY_VERASE, c) ? 0 :
                       cc_is(p, PTY_VKILL, c) ? 1 : 2;
            erase_input(p, kind);
            return 1;
        }
        if ((lflag & PTY_IEXTEN) && cc_is(p, PTY_VLNEXT, c)) {
            p->lnext = 1;
            if (lflag & PTY_ECHO) {
                finish_erasing(p);
                if (lflag & PTY_ECHOCTL) {
                    process_output_byte(p, '^');
                    process_output_byte(p, '\b');
                }
            }
            return 1;
        }
        if ((lflag & PTY_IEXTEN) && (lflag & PTY_ECHO) && cc_is(p, PTY_VREPRINT, c)) {
            finish_erasing(p);
            echo_char(p, c);
            process_output_byte(p, '\n');
            uint32_t start = (p->in_head - p->line_len) & PTY_N_TTY_MASK;
            for (uint32_t k = 0; k < p->line_len; ++k)
                echo_char(p, p->in_buf[(start + k) & PTY_N_TTY_MASK]);
            return 1;
        }
        if (c == '\n') {
            if (p->in_count >= PTY_N_TTY_BUF_SIZE)
                return 0;
            if (lflag & (PTY_ECHO | PTY_ECHONL))
                process_output_byte(p, '\n');
            in_push_locked(p, c, PTY_IN_EOL_F);
            return 1;
        }
        if (cc_is(p, PTY_VEOF, c)) {
            if (p->in_count >= PTY_N_TTY_BUF_SIZE)
                return 0;
            in_push_locked(p, 0, PTY_IN_EOF_F);
            return 1;
        }
        if (cc_is(p, PTY_VEOL, c) || ((lflag & PTY_IEXTEN) && cc_is(p, PTY_VEOL2, c))) {
            if (p->in_count >= PTY_N_TTY_BUF_SIZE)
                return 0;
            if (lflag & PTY_ECHO) {
                if (!p->line_len)
                    p->canon_column = p->column;
                echo_char(p, c);
            }
            in_push_locked(p, c, PTY_IN_EOL_F);
            return 1;
        }
    }

    unsigned need = (iflag & PTY_PARMRK) && c == 0xff ? 2u : 1u;
    if (!is_canon(p)) {
        if (p->in_count + need > PTY_N_TTY_BUF_SIZE)
            return 0;
    } else {
        if (p->line_len + need > PTY_N_TTY_BUF_SIZE - 1u) {
            // Linux discards non-EOL overflow of an unterminated canonical line.
            return 1;
        }
        if (p->in_count + need > PTY_N_TTY_BUF_SIZE)
            return 0;
    }
    if (lflag & PTY_ECHO) {
        finish_erasing(p);
        if (!p->line_len)
            p->canon_column = p->column;
        echo_char(p, c);
    }
    in_push_locked(p, c, 0);
    if (need == 2)
        in_push_locked(p, c, 0);
    return 1;
}

// IXOFF watermarks: send VSTOP/VSTART toward master when input ring fills/drains.
static void ixoff_check_locked(struct pty_pair *p) {
    if (!(p->tios.c_iflag & PTY_IXOFF))
        return;
    if (!p->ixoff_sent && p->in_count > PTY_N_TTY_BUF_SIZE - 512u) {
        unsigned char ch = p->tios.c_cc[PTY_VSTOP];
        if (ch && out_push_locked(p, ch) == 0)
            p->ixoff_sent = 1;
    } else if (p->ixoff_sent && p->in_count < PTY_N_TTY_BUF_SIZE - 512u) {
        unsigned char ch = p->tios.c_cc[PTY_VSTART];
        if (ch && out_push_locked(p, ch) == 0)
            p->ixoff_sent = 0;
    }
}

// Lifetime pin for in-flight core calls. Pair memory is only freed by pair_call_end.
static struct pty_pair *pair_call_begin(const struct pty_handle *h, int lock_out) {
    if (!h || !h->pair)
        return NULL;
    struct pty_pair *p = h->pair;
    spin_acquire(&p->lock);
    if (p->magic != PTY_PAIR_MAGIC || p->used != 1 || p->generation != h->generation ||
        (h->side != PTY_SIDE_MASTER && h->side != PTY_SIDE_SLAVE)) {
        spin_release(&p->lock);
        return NULL;
    }
    p->active_calls++;
    if (!lock_out)
        spin_release(&p->lock);
    return p;
}
static void pair_call_end(struct pty_core *core, struct pty_pair *p) {
    (void)core;
    spin_acquire(&p->lock);
    unsigned left = --p->active_calls;
    if (!left && p->used == 2 && !p->external) {
        p->used = 3;
        p->magic = 0;
        spin_release(&p->lock);
        free(p);
        return;
    }
    spin_release(&p->lock);
}

static void remove_from_tables(struct pty_core *core, struct pty_pair *p) {
    for (unsigned i = 0; i < PTY_MAX_PAIRS; ++i)
        if (core->slots[i] == p)
            core->slots[i] = NULL;
    for (unsigned i = 0; i < PTY_MAX_EXTRA_PAIRS; ++i)
        if (core->extra[i] == p)
            core->extra[i] = NULL;
}
static int pair_in_tables(const struct pty_core *core, const struct pty_pair *p) {
    for (unsigned i = 0; i < PTY_MAX_PAIRS; ++i)
        if (core->slots[i] == p)
            return 1;
    for (unsigned i = 0; i < PTY_MAX_EXTRA_PAIRS; ++i)
        if (core->extra[i] == p)
            return 1;
    return 0;
}
// Requires core->table_lock held. Returns a pair matching index/instance and checks state.
// Requires core->table_lock held. On match returns pair with pair->lock held and
// verified active/node_visible. Non-mutating immutable fields are read before lock.
static struct pty_pair *find_pair_locked(struct pty_core *core, unsigned index, unsigned instance_id) {
    struct pty_pair *p = core->slots[index];
    if (p && p->index == index && p->instance_id == instance_id) {
        spin_acquire(&p->lock);
        if (p->magic == PTY_PAIR_MAGIC && p->used == 1 && p->node_visible)
            return p;
        spin_release(&p->lock);
    }
    for (unsigned i = 0; i < PTY_MAX_PAIRS; ++i) {
        p = core->slots[i];
        if (!p || p == core->slots[index] || p->index != index || p->instance_id != instance_id)
            continue;
        spin_acquire(&p->lock);
        if (p->magic == PTY_PAIR_MAGIC && p->used == 1 && p->node_visible)
            return p;
        spin_release(&p->lock);
    }
    for (unsigned i = 0; i < PTY_MAX_EXTRA_PAIRS; ++i) {
        p = core->extra[i];
        if (!p || p->index != index || p->instance_id != instance_id)
            continue;
        spin_acquire(&p->lock);
        if (p->magic == PTY_PAIR_MAGIC && p->used == 1 && p->node_visible)
            return p;
        spin_release(&p->lock);
    }
    return NULL;
}

void pty_core_init(struct pty_core *core, const struct pty_core_ops *ops, void *cb_ctx) {
    memset(core, 0, sizeof *core);
    atomic_flag_clear_explicit(&core->table_lock, memory_order_release);
    if (ops)
        core->ops = *ops;
    core->cb_ctx = cb_ctx;
    core->next_gen = 1;
    core->next_instance_id = 1;
    core->default_mount.used = 1;
    strcpy(core->default_mount.target, "/dev/pts");
    core->default_mount.mode = 0620;
    core->default_mount.ptmxmode = 0666;
    core->default_mount.max_pairs = PTY_DEFAULT_MAX_INDICES;
}

int pty_core_create_pair(struct pty_core *core, void *external_mem,
                         unsigned instance_id, unsigned mode, unsigned uid, unsigned gid,
                         struct pty_handle *master_out) {
    if (!core || !master_out)
        return -PTY_EINVAL;
    struct pty_pair *p;
    if (external_mem) {
        memset(external_mem, 0, sizeof *p);
        p = external_mem;
    } else {
        p = calloc(1, sizeof *p);
        if (!p)
            return -PTY_ENOMEM;
    }
    atomic_flag_clear_explicit(&p->lock, memory_order_release);

    spin_acquire(&core->table_lock);
    unsigned idx = PTY_MAX_PAIRS;
    for (unsigned i = 0; i < PTY_MAX_PAIRS; ++i) {
        if (core->slots[i])
            continue;
        int used = 0;
        for (unsigned j = 0; j < PTY_MAX_EXTRA_PAIRS; ++j)
            if (core->extra[j] && core->extra[j]->index == i) {
                used = 1;
                break;
            }
        if (!used) {
            idx = i;
            break;
        }
    }
    if (idx == PTY_MAX_PAIRS) {
        spin_release(&core->table_lock);
        if (!external_mem)
            free(p);
        return -PTY_ENOSPC;
    }
    // Enforce devpts max= limit for an instance that configures a smaller cap.
    int limit = PTY_MAX_PAIRS;
    for (unsigned i = 0; i < core->mount_count; ++i) {
        const struct pty_devpts_mount *m = &core->mounts[i];
        if (m->used && m->instance_id == instance_id) {
            limit = m->max_pairs;
            break;
        }
    }
    if (limit < PTY_MAX_PAIRS) {
        int count = 0;
        for (unsigned i = 0; i < PTY_MAX_PAIRS; ++i)
            if (core->slots[i] && core->slots[i]->instance_id == instance_id)
                count++;
        if (count >= limit) {
            spin_release(&core->table_lock);
            if (!external_mem)
                free(p);
            return -PTY_ENOSPC;
        }
    }
    uint32_t gen = ++core->next_gen;
    if (!gen)
        gen = ++core->next_gen;
    spin_acquire(&p->lock);
    p->magic = PTY_PAIR_MAGIC;
    p->used = 1;
    p->external = external_mem != NULL;
    p->index = idx;
    p->generation = gen;
    p->instance_id = instance_id;
    p->master_refs = 1;
    p->slave_refs = 0;
    p->locked = 1;
    p->node_visible = 1;
    p->mode = mode & 0777u;
    p->uid = uid;
    p->gid = gid;
    p->ispeed = p->ospeed = 38400;
    pty_default_termios(&p->tios);
    publish_ready_locked(p);
    spin_release(&p->lock);

    core->slots[idx] = p;
    spin_release(&core->table_lock);

    master_out->pair = p;
    master_out->generation = gen;
    master_out->side = PTY_SIDE_MASTER;
    notify_pair(core, p);
    return 0;
}

int pty_core_attach_pair(struct pty_core *core, struct pty_pair *p, uint32_t generation) {
    if (!core || !p || !generation)
        return -PTY_EINVAL;
    spin_acquire(&core->table_lock);
    spin_acquire(&p->lock);
    int ok = p->magic == PTY_PAIR_MAGIC && p->used == 1 && p->generation == generation;
    spin_release(&p->lock);
    if (!ok) {
        spin_release(&core->table_lock);
        return -PTY_EIO;
    }
    if (pair_in_tables(core, p)) {
        spin_release(&core->table_lock);
        return 0;
    }
    if (!core->slots[p->index]) {
        core->slots[p->index] = p;
        spin_release(&core->table_lock);
        return 0;
    }
    for (unsigned i = 0; i < PTY_MAX_EXTRA_PAIRS; ++i) {
        if (!core->extra[i]) {
            core->extra[i] = p;
            spin_release(&core->table_lock);
            return 0;
        }
    }
    spin_release(&core->table_lock);
    return -PTY_ENOSPC;
}

void pty_core_detach_pair(struct pty_core *core, struct pty_pair *p) {
    if (!core || !p)
        return;
    spin_acquire(&core->table_lock);
    remove_from_tables(core, p);
    spin_release(&core->table_lock);
}

int pty_core_open_slave_index(struct pty_core *core, unsigned index, unsigned instance_id,
                              struct pty_handle *slave_out) {
    if (!core || !slave_out)
        return -PTY_EINVAL;
    spin_acquire(&core->table_lock);
    struct pty_pair *p = find_pair_locked(core, index, instance_id); // pair lock held
    if (!p) {
        spin_release(&core->table_lock);
        return -PTY_ENOENT;
    }
    int rc = 0;
    if (p->master_closed || p->slave_hungup)
        rc = -PTY_EIO;
    else if (p->locked)
        rc = -PTY_EACCES;
    else if (p->excl)
        rc = -PTY_EBUSY;
    if (!rc) {
        p->slave_refs++;
        p->slave_ever_opened = 1;
        p->slave_closed = 0;
        publish_ready_locked(p);
        slave_out->pair = p;
        slave_out->generation = p->generation;
        slave_out->side = PTY_SIDE_SLAVE;
    }
    spin_release(&p->lock);
    spin_release(&core->table_lock);
    if (!rc)
        notify_pair(core, p);
    return rc;
}

int pty_core_open_slave_pair(struct pty_core *core, struct pty_pair *p, uint32_t generation,
                             struct pty_handle *slave_out) {
    if (!core || !p || !slave_out)
        return -PTY_EINVAL;
    spin_acquire(&p->lock);
    int ok = p->magic == PTY_PAIR_MAGIC && p->used == 1 && p->generation == generation;
    spin_release(&p->lock);
    if (!ok)
        return -PTY_EIO;
    spin_acquire(&p->lock);
    int rc = 0;
    if (!p->node_visible)
        rc = -PTY_ENOENT;
    else if (p->master_closed || p->slave_hungup)
        rc = -PTY_EIO;
    else if (p->locked)
        rc = -PTY_EACCES;
    else if (p->excl)
        rc = -PTY_EBUSY;
    if (!rc) {
        p->slave_refs++;
        p->slave_ever_opened = 1;
        p->slave_closed = 0;
        publish_ready_locked(p);
        *slave_out = (struct pty_handle){p, p->generation, PTY_SIDE_SLAVE};
    }
    spin_release(&p->lock);
    if (!rc)
        notify_pair(core, p);
    return rc;
}

int pty_core_inherit_ref(struct pty_core *core, const struct pty_handle *src,
                         struct pty_handle *out) {
    if (!core || !src || !out)
        return -PTY_EINVAL;
    struct pty_handle h = *src;
    struct pty_pair *p = pair_call_begin(&h, 1);
    if (!p)
        return -PTY_EIO;
    int rc = 0;
    if (h.side == PTY_SIDE_MASTER) {
        if (p->master_closed) {
            rc = -PTY_EIO;
        } else {
            p->master_refs++;
        }
    } else {
        if (p->slave_hungup || p->master_closed) {
            rc = -PTY_EIO;
        } else {
            p->slave_refs++;
            p->slave_ever_opened = 1;
            p->slave_closed = 0;
        }
    }
    if (!rc) {
        publish_ready_locked(p);
        *out = h;
    }
    spin_release(&p->lock);
    if (!rc)
        notify_pair(core, p);
    pair_call_end(core, p);
    return rc;
}

int pty_core_close(struct pty_core *core, struct pty_handle *h) {
    return pty_core_close_session(core, h, NULL);
}

int pty_core_close_session(struct pty_core *core, struct pty_handle *h, int *released_sid) {
    if (released_sid)
        *released_sid = 0;
    if (!core || !h || !h->pair)
        return -PTY_EINVAL;
    struct pty_handle hh = *h;
    struct pty_pair *p = pair_call_begin(&hh, 1);
    if (!p)
        return -PTY_EIO;
    struct pty_siglist sl = {{0}, {0}, 0};
    int reaped = 0;

    if (h->side == PTY_SIDE_MASTER) {
        if (p->master_refs > 0)
            p->master_refs--;
        if (p->master_refs == 0 && !p->master_closed) {
            if (released_sid)
                *released_sid = p->session_sid;
            p->master_closed = 1;
            p->node_visible = 0;
            p->slave_hungup = 1;
            p->pktmode = 0;
            p->pktstatus = 0;
            if (p->fg_pgid > 0) {
                sig_push(p, &sl, PTY_SIGHUP);
                sig_push(p, &sl, PTY_SIGCONT);
            }
            p->session_sid = 0;
            p->fg_pgid = 0;
        }
    } else {
        if (p->slave_refs > 0)
            p->slave_refs--;
        if (p->slave_ever_opened && p->slave_refs == 0)
            p->slave_closed = 1;
    }
    if (p->master_refs == 0 && p->slave_refs == 0)
        reaped = 1;
    publish_ready_locked(p);
    spin_release(&p->lock);

    if (reaped) {
        spin_acquire(&core->table_lock);
        spin_acquire(&p->lock);
        p->used = 2;
        spin_release(&p->lock);
        remove_from_tables(core, p);
        spin_release(&core->table_lock);
    }
    dispatch_sigs(core, &sl);
    notify_pair(core, p);
    pair_call_end(core, p);
    return 0;
}

int pty_core_set_session(struct pty_core *core, const struct pty_handle *h, int sid, int pgrp) {
    if (!core || !h || !h->pair)
        return -PTY_EINVAL;
    struct pty_pair *p = pair_call_begin(h, 1);
    if (!p)
        return -PTY_EIO;
    // A concurrent last master close may have run after PAL reservation.
    if (p->master_closed || (p->session_sid && p->session_sid != sid)) {
        spin_release(&p->lock);
        pair_call_end(core, p);
        return -PTY_ENOTTY;
    }
    p->session_sid = sid;
    p->fg_pgid = pgrp > 0 ? pgrp : sid;
    publish_ready_locked(p);
    spin_release(&p->lock);
    notify_pair(core, p);
    pair_call_end(core, p);
    return 0;
}

// Parse helpers for mount options.
static int parse_digits(const char *s, size_t n, unsigned base, uint64_t maxv, uint64_t *out) {
    if (!n)
        return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        char c = s[i];
        unsigned d;
        if (c >= '0' && c <= '9')
            d = (unsigned)(c - '0');
        else
            return -1;
        if (d >= base)
            return -1;
        if (v > (maxv - d) / base)
            return -1;
        v = v * base + d;
    }
    *out = v;
    return 0;
}

int pty_core_mount_devpts(struct pty_core *core, const char *target,
                          unsigned long flags, const char *options) {
    if (!core || !target || target[0] != '/')
        return -PTY_EINVAL;
    struct pty_devpts_mount m;
    memset(&m, 0, sizeof m);
    m.used = 1;
    m.mode = 0620;
    m.ptmxmode = 0666;
    m.max_pairs = PTY_DEFAULT_MAX_INDICES;

    const unsigned long allowed = 1UL | 2UL | 4UL | 8UL | 32UL | 1024UL | 2048UL |
                                  32768UL | (1UL << 21) | (1UL << 24);
    if (flags & ~allowed)
        return -PTY_EINVAL;
    m.flags = flags;
    size_t tn = strlen(target);
    if (!tn || tn >= sizeof m.target || (tn == 1 && target[0] == '/'))
        return -PTY_EINVAL;
    memcpy(m.target, target, tn);
    while (tn > 1 && m.target[tn - 1] == '/')
        tn--;
    m.target[tn] = 0;

    if (options) {
        const char *p = options;
        while (*p) {
            const char *comma = strchr(p, ',');
            size_t len = comma ? (size_t)(comma - p) : strlen(p);
            if (len >= 128)
                return -PTY_EINVAL;
            if (len) {
                char tok[128];
                memcpy(tok, p, len);
                tok[len] = 0;
                uint64_t v = 0;
                if (!strncmp(tok, "mode=", 5)) {
                    if (parse_digits(tok + 5, strlen(tok + 5), 8, 0xffff, &v))
                        return -PTY_EINVAL;
                    m.mode = (unsigned)v & 0777u;
                } else if (!strncmp(tok, "ptmxmode=", 9)) {
                    if (parse_digits(tok + 9, strlen(tok + 9), 8, 0xffff, &v))
                        return -PTY_EINVAL;
                    m.ptmxmode = (unsigned)v & 0777u;
                } else if (!strncmp(tok, "gid=", 4)) {
                    if (parse_digits(tok + 4, strlen(tok + 4), 10, 0xffffffffULL, &v))
                        return -PTY_EINVAL;
                    m.gid = (unsigned)v;
                    m.setgid = 1;
                } else if (!strncmp(tok, "uid=", 4)) {
                    if (parse_digits(tok + 4, strlen(tok + 4), 10, 0xffffffffULL, &v))
                        return -PTY_EINVAL;
                    m.uid = (unsigned)v;
                    m.setuid = 1;
                } else if (!strncmp(tok, "max=", 4)) {
                    if (parse_digits(tok + 4, strlen(tok + 4), 10, PTY_MAX_PAIRS, &v))
                        return -PTY_EINVAL;
                    m.max_pairs = (int)v;
                } else if (!strcmp(tok, "newinstance")) {
                    m.newinstance = 1;
                } else {
                    return -PTY_EINVAL;
                }
            }
            if (!comma)
                break;
            p = comma + 1;
        }
    }

    spin_acquire(&core->table_lock);
    if (flags & 32UL) { // MS_REMOUNT
        for (unsigned i = core->mount_count; i-- > 0;) {
            struct pty_devpts_mount *cur = &core->mounts[i];
            if (cur->used && !strcmp(cur->target, m.target)) {
                unsigned inst = cur->instance_id;
                m.newinstance = cur->newinstance;
                m.instance_id = inst;
                *cur = m;
                if (!strcmp(m.target, "/dev/pts"))
                    core->default_mount = *cur;
                spin_release(&core->table_lock);
                return 0;
            }
        }
        spin_release(&core->table_lock);
        return -PTY_ENOENT;
    }
    if (core->mount_count >= PTY_MAX_MOUNTS) {
        spin_release(&core->table_lock);
        return -PTY_ENOSPC;
    }
    m.instance_id = 0;
    if (m.newinstance) {
        uint32_t id = core->next_instance_id++;
        if (!id)
            id = core->next_instance_id++;
        m.instance_id = id;
    }
    core->mounts[core->mount_count++] = m;
    if (!strcmp(m.target, "/dev/pts"))
        core->default_mount = m;
    spin_release(&core->table_lock);
    return 0;
}

int pty_core_umount_devpts(struct pty_core *core, const char *target) {
    if (!core || !target)
        return -PTY_EINVAL;
    spin_acquire(&core->table_lock);
    for (unsigned i = core->mount_count; i-- > 0;) {
        if (core->mounts[i].used && !strcmp(core->mounts[i].target, target)) {
            for (unsigned j = i + 1; j < core->mount_count; ++j)
                core->mounts[j - 1] = core->mounts[j];
            core->mount_count--;
            memset(&core->mounts[core->mount_count], 0, sizeof core->mounts[0]);
            // Restore default mount view of /dev/pts from remaining newest mount.
            core->default_mount.used = 1;
            strcpy(core->default_mount.target, "/dev/pts");
            core->default_mount.mode = 0620;
            core->default_mount.ptmxmode = 0666;
            core->default_mount.max_pairs = PTY_DEFAULT_MAX_INDICES;
            for (unsigned j = core->mount_count; j-- > 0;) {
                if (!strcmp(core->mounts[j].target, "/dev/pts")) {
                    core->default_mount = core->mounts[j];
                    break;
                }
            }
            spin_release(&core->table_lock);
            return 0;
        }
    }
    spin_release(&core->table_lock);
    return -PTY_ENOENT;
}

int pty_core_is_devpts_mount(const struct pty_core *core, const char *target) {
    if (!core || !target)
        return 0;
    if (!strcmp(target, "/dev/pts"))
        return 1;
    for (unsigned i = 0; i < core->mount_count; ++i)
        if (core->mounts[i].used && !strcmp(core->mounts[i].target, target))
            return 1;
    return 0;
}

static int below_root(const char *path, const char *root) {
    size_t n = strlen(root);
    return !strncmp(path, root, n) && (!path[n] || path[n] == '/');
}

int pty_core_path_lookup(struct pty_core *core, const char *path,
                         int *kind_out, unsigned *index_out,
                         struct pty_devpts_mount *mount_out) {
    if (!core || !path || !kind_out || !index_out || !mount_out)
        return -PTY_EINVAL;
    if (strcmp(path, "/dev/ptmx") == 0) {
        *kind_out = PTY_PATH_PTMX_DEV;
        *index_out = 0;
        *mount_out = core->default_mount;
        return 0;
    }
    const struct pty_devpts_mount *best = NULL;
    const char *root = NULL;
    if (below_root(path, "/dev/pts")) {
        root = "/dev/pts";
        best = &core->default_mount;
        for (unsigned i = core->mount_count; i-- > 0;) {
            if (core->mounts[i].used && !strcmp(core->mounts[i].target, "/dev/pts")) {
                best = &core->mounts[i];
                break;
            }
        }
    }
    for (unsigned i = core->mount_count; i-- > 0;) {
        const struct pty_devpts_mount *m = &core->mounts[i];
        if (!m->used)
            continue;
        if (below_root(path, m->target)) {
            if (!root || strlen(m->target) > strlen(root)) {
                root = m->target;
                best = m;
            }
        }
    }
    if (!root || !best)
        return -1;

    size_t rlen = strlen(root);
    const char *rest = path + rlen;
    if (!*rest) {
        *kind_out = PTY_PATH_DIR;
        *index_out = 0;
        *mount_out = *best;
        return 0;
    }
    if (rest[0] != '/')
        return -1;
    const char *name = rest + 1;
    if (!*name || strchr(name, '/'))
        return -1;
    if (!strcmp(name, "ptmx")) {
        *kind_out = PTY_PATH_PTMX_IN_FS;
        *index_out = 0;
        *mount_out = *best;
        return 0;
    }
    uint64_t v = 0;
    size_t nlen = strlen(name);
    if (parse_digits(name, nlen, 10, 0xffffffffULL, &v) || v >= PTY_MAX_PAIRS) {
        // Inside a devpts directory, but not a live node name (ENOENT, not ENOSYS).
        *kind_out = PTY_PATH_NONE;
        *index_out = 0;
        *mount_out = *best;
        return 0;
    }
    *kind_out = PTY_PATH_SLAVE;
    *index_out = (unsigned)v;
    *mount_out = *best;
    return 0;
}

int pty_core_slave_info(struct pty_core *core, unsigned index, unsigned instance_id,
                        struct pty_node_info *out) {
    if (!core || !out)
        return -PTY_EINVAL;
    spin_acquire(&core->table_lock);
    struct pty_pair *p = find_pair_locked(core, index, instance_id); // pair lock held
    if (p) {
        memset(out, 0, sizeof *out);
        out->index = p->index;
        out->mode = p->mode;
        out->uid = p->uid;
        out->gid = p->gid;
        out->instance_id = p->instance_id;
        out->generation = p->generation;
        out->rdev = pty_slave_rdev(p->index);
        out->ino = p->index + 3u;
        out->pair = p;
        spin_release(&p->lock);
    }
    spin_release(&core->table_lock);
    return p ? 0 : -PTY_ENOENT;
}

// ==================== Read / write loops ====================

static uint64_t call_now(struct pty_core *core, pty_now_fn fn, void *ctx) {
    if (fn)
        return fn(ctx);
    if (core->ops.now_ns)
        return core->ops.now_ns(core->cb_ctx);
    return 0;
}

// Consume up to cap bytes from a complete canonical line. Caller holds p->lock.
static size_t canon_consume_locked(struct pty_pair *p, unsigned char *dst, size_t cap,
                                   int *line_done) {
    size_t lim = p->in_count < cap ? p->in_count : cap;
    size_t found = lim;
    unsigned char found_fl = 0;
    for (size_t i = 0; i < lim; ++i) {
        unsigned char fl = p->in_flag[(p->in_tail + i) & PTY_N_TTY_MASK];
        if (fl & (PTY_IN_EOL_F | PTY_IN_EOF_F)) {
            found = i;
            found_fl = fl;
            break;
        }
    }
    size_t copy_n = 0, consume_n = 0;
    if (found < lim) {
        consume_n = found + 1;
        copy_n = (found_fl & PTY_IN_EOF_F) ? found : found + 1;
        *line_done = 1;
    } else {
        copy_n = consume_n = lim;
        *line_done = 0;
    }
    for (size_t k = 0; k < copy_n; ++k)
        dst[k] = p->in_buf[(p->in_tail + k) & PTY_N_TTY_MASK];
    for (size_t k = 0; k < consume_n; ++k)
        (void)in_pop_front_locked(p, NULL);
    ixoff_check_locked(p);
    return copy_n;
}

static void raw_consume_locked(struct pty_pair *p, unsigned char *dst, size_t n) {
    for (size_t k = 0; k < n; ++k)
        dst[k] = in_pop_front_locked(p, NULL);
    if (!is_canon(p))
        p->line_len = p->in_count;
    ixoff_check_locked(p);
}

static int slave_inq_locked(const struct pty_pair *p) {
    if (!is_canon(p))
        return (int)p->in_count;
    // Linux inq_canon: count bytes up to canon_head excluding disabled EOF bytes.
    size_t cur = 0, total_to_last_eol = 0;
    for (uint32_t k = 0; k < p->in_count; ++k) {
        unsigned char fl = p->in_flag[(p->in_tail + k) & PTY_N_TTY_MASK];
        if (fl & PTY_IN_EOF_F) {
            total_to_last_eol = cur;
        } else if (fl & PTY_IN_EOL_F) {
            cur++;
            total_to_last_eol = cur;
        } else {
            cur++;
        }
    }
    return (int)total_to_last_eol;
}

long pty_core_read(struct pty_core *core, const struct pty_handle *h, void *dst, size_t count,
                   int nonblock, pty_now_fn now_fn, void *now_ctx,
                   pty_wait_fn wait_fn, void *wait_ctx) {
    if (!core || (!dst && count))
        return -PTY_EINVAL;
    struct pty_handle hh = *h;
    struct pty_pair *p = pair_call_begin(&hh, 0);
    if (!p)
        return -PTY_EIO;
    if (!count) {
        pair_call_end(core, p);
        return 0;
    }

    long ret = 0;
    if (h->side == PTY_SIDE_MASTER) {
        uint8_t *out = dst;
        size_t total = 0;
        for (;;) {
            spin_acquire(&p->lock);
            if (p->used != 1 || p->generation != h->generation) {
                spin_release(&p->lock);
                ret = total ? (long)total : -PTY_EIO;
                break;
            }
            if (p->pktmode && p->pktstatus) {
                out[total++] = p->pktstatus;
                p->pktstatus = 0;
                publish_ready_locked(p);
                spin_release(&p->lock);
                notify_pair(core, p);
                ret = (long)total;
                break;
            }
            if (p->out_count) {
                if (p->pktmode && total == 0)
                    out[total++] = PTY_TIOCPKT_DATA;
                size_t n = p->out_count < (count - total) ? p->out_count : count - total;
                for (size_t k = 0; k < n; ++k)
                    out[total++] = p->out_buf[(p->out_tail + k) & PTY_OUT_BUF_MASK];
                p->out_tail = (p->out_tail + n) & PTY_OUT_BUF_MASK;
                p->out_count -= n;
                publish_ready_locked(p);
                spin_release(&p->lock);
                notify_pair(core, p);
                ret = (long)total;
                break;
            }
            if (p->slave_closed || p->slave_hungup) {
                spin_release(&p->lock);
                ret = total ? (long)total : -PTY_EIO;
                break;
            }
            if (nonblock) {
                spin_release(&p->lock);
                ret = total ? (long)total : -PTY_EAGAIN;
                break;
            }
            spin_release(&p->lock);
            if (!wait_fn) {
                ret = total ? (long)total : -PTY_EAGAIN;
                break;
            }
            int wrc = wait_fn(wait_ctx, UINT64_MAX, PTY_SIDE_MASTER, 0);
            if (wrc < 0) {
                ret = total ? (long)total : wrc;
                break;
            }
        }
    } else if (is_canon(p)) {
        // Canonical slave read: one line per read, VEOF delivers without EOF byte.
        uint8_t *out = dst;
        size_t total = 0;
        for (;;) {
            spin_acquire(&p->lock);
            if (p->used != 1 || p->generation != h->generation) {
                spin_release(&p->lock);
                ret = total ? (long)total : -PTY_EIO;
                break;
            }
            if (p->canon_lines > 0) {
                int line_done = 0;
                total += canon_consume_locked(p, out + total, count - total, &line_done);
                publish_ready_locked(p);
                spin_release(&p->lock);
                notify_pair(core, p);
                if (line_done || total >= count) {
                    ret = (long)total;
                    break;
                }
                continue;
            }
            if (p->master_closed || p->slave_hungup) {
                spin_release(&p->lock);
                ret = (long)total;
                break;
            }
            if (nonblock) {
                spin_release(&p->lock);
                ret = total ? (long)total : -PTY_EAGAIN;
                break;
            }
            spin_release(&p->lock);
            if (!wait_fn) {
                ret = total ? (long)total : -PTY_EAGAIN;
                break;
            }
            int wrc = wait_fn(wait_ctx, UINT64_MAX, PTY_SIDE_SLAVE, 0);
            if (wrc < 0) {
                ret = total ? (long)total : wrc;
                break;
            }
        }
    } else {
        // Non-canonical VMIN/VTIME state machine (Linux n_tty_read semantics).
        uint8_t *out = dst;
        size_t total = 0;
        unsigned vmin = p->tios.c_cc[PTY_VMIN];
        uint64_t time_ns = (uint64_t)p->tios.c_cc[PTY_VTIME] * 100000000ULL;
        size_t minimum = vmin ? vmin : 1u;
        uint64_t timeout_ns = vmin ? UINT64_MAX : time_ns;
        uint64_t deadline_ns = 0;
        for (;;) {
            spin_acquire(&p->lock);
            if (p->used != 1 || p->generation != h->generation) {
                spin_release(&p->lock);
                ret = total ? (long)total : -PTY_EIO;
                break;
            }
            if (p->in_count) {
                size_t n = p->in_count < (count - total) ? p->in_count : count - total;
                raw_consume_locked(p, out + total, n);
                total += n;
                publish_ready_locked(p);
                spin_release(&p->lock);
                notify_pair(core, p);
                if (total >= minimum || total >= count) {
                    ret = (long)total;
                    break;
                }
                if (time_ns) {
                    timeout_ns = time_ns;
                    deadline_ns = 0; // arm inter-byte deadline on next wait
                }
                continue;
            }
            if (p->master_closed || p->slave_hungup) {
                spin_release(&p->lock);
                ret = (long)total;
                break;
            }
            if (timeout_ns == 0) {
                spin_release(&p->lock);
                ret = (long)total; // VMIN=0, VTIME=0 immediate return
                break;
            }
            if (nonblock) {
                spin_release(&p->lock);
                ret = total ? (long)total : -PTY_EAGAIN;
                break;
            }
            uint64_t wait_ns = timeout_ns;
            if (timeout_ns != UINT64_MAX) {
                uint64_t now = call_now(core, now_fn, now_ctx);
                if (!deadline_ns)
                    deadline_ns = now + timeout_ns;
                if (now >= deadline_ns) {
                    spin_release(&p->lock);
                    ret = (long)total;
                    break;
                }
                wait_ns = deadline_ns - now;
            }
            spin_release(&p->lock);
            if (!wait_fn) {
                ret = total ? (long)total : -PTY_EAGAIN;
                break;
            }
            int wrc = wait_fn(wait_ctx, wait_ns, PTY_SIDE_SLAVE, 0);
            if (wrc < 0) {
                ret = total ? (long)total : wrc;
                break;
            }
        }
    }
    pair_call_end(core, p);
    return ret;
}

long pty_core_write(struct pty_core *core, const struct pty_handle *h, const void *src, size_t count,
                    int nonblock, pty_now_fn now_fn, void *now_ctx,
                    pty_wait_fn wait_fn, void *wait_ctx) {
    (void)now_fn;
    (void)now_ctx;
    if (!core || (!src && count))
        return -PTY_EINVAL;
    struct pty_handle hh = *h;
    struct pty_pair *p = pair_call_begin(&hh, 0);
    if (!p)
        return -PTY_EIO;
    const uint8_t *in = src;
    size_t total = 0;

    for (;;) {
        struct pty_siglist sl = {{0}, {0}, 0};
        size_t step = count - total;
        if (step > 512)
            step = 512; // bound pending signals and lock hold time

        spin_acquire(&p->lock);
        if (p->used != 1 || p->generation != h->generation) {
            spin_release(&p->lock);
            pair_call_end(core, p);
            return total ? (long)total : -PTY_EIO;
        }
        long consumed;
        if (h->side == PTY_SIDE_MASTER) {
            if (p->slave_closed || p->master_closed) {
                spin_release(&p->lock);
                pair_call_end(core, p);
                return total ? (long)total : -PTY_EIO;
            }
            size_t i = 0;
            while (i < step) {
                if (sl.n >= sizeof sl.sig / sizeof sl.sig[0] - 1)
                    break;
                if (!ldisc_receive_byte(p, in[total + i], &sl))
                    break;
                i++;
            }
            ixoff_check_locked(p);
            consumed = i ? (long)i : (count == 0 ? 0 : -PTY_EAGAIN);
        } else {
            if (p->master_closed || p->slave_hungup) {
                spin_release(&p->lock);
                pair_call_end(core, p);
                return total ? (long)total : -PTY_EIO;
            }
            size_t i = 0;
            while (i < step) {
                if (flow_stopped(p) || !process_output_byte(p, in[total + i]))
                    break;
                i++;
            }
            consumed = i ? (long)i : (count == 0 ? 0 : -PTY_EAGAIN);
        }
        publish_ready_locked(p);
        spin_release(&p->lock);

        dispatch_sigs(core, &sl);
        if (consumed > 0 || count)
            notify_pair(core, p);

        if (consumed < 0) {
            if (nonblock || !wait_fn || count == 0) {
                pair_call_end(core, p);
                return total ? (long)total : consumed;
            }
            int wrc = wait_fn(wait_ctx, UINT64_MAX, h->side, 1);
            if (wrc < 0) {
                pair_call_end(core, p);
                return total ? (long)total : wrc;
            }
            continue;
        }
        total += (size_t)consumed;
        if (nonblock || total >= count || !count) {
            pair_call_end(core, p);
            return (long)total;
        }
    }
}

unsigned pty_core_poll(const struct pty_handle *h) {
    if (!h || !h->pair)
        return PTY_POLLNVAL;
    struct pty_handle hh = *h;
    struct pty_pair *p = pair_call_begin(&hh, 1);
    if (!p)
        return PTY_POLLNVAL;
    publish_ready_locked(p);
    unsigned r = atomic_load_explicit(&p->ready_bits[h->side == PTY_SIDE_SLAVE ? 1 : 0],
                                      memory_order_relaxed);
    spin_release(&p->lock);
    pair_call_end(NULL, p);
    return r;
}

int pty_core_inq(const struct pty_handle *h) {
    if (!h || !h->pair)
        return -PTY_EINVAL;
    struct pty_handle hh = *h;
    struct pty_pair *p = pair_call_begin(&hh, 1);
    if (!p)
        return -PTY_EIO;
    int v;
    if (h->side == PTY_SIDE_MASTER) {
        v = (p->pktmode && p->pktstatus) ? 1 :
            (p->pktmode && p->out_count) ? (int)p->out_count + 1 : (int)p->out_count;
    } else {
        v = slave_inq_locked(p);
    }
    spin_release(&p->lock);
    pair_call_end(NULL, p);
    return v;
}

// ==================== Ioctl implementation ====================

static void set_termios_locked(struct pty_pair *p, struct pty_termios nt, int flush) {
    nt.c_cflag = (nt.c_cflag & ~(PTY_CSIZE | PTY_PARENB)) | (PTY_CS8 | PTY_CREAD);
    uint32_t old_lflag = p->tios.c_lflag;
    int old_std_flow = (p->tios.c_iflag & PTY_IXON) &&
                       p->tios.c_cc[PTY_VSTOP] == 0x13 && p->tios.c_cc[PTY_VSTART] == 0x11;
    int new_std_flow = (nt.c_iflag & PTY_IXON) &&
                       nt.c_cc[PTY_VSTOP] == 0x13 && nt.c_cc[PTY_VSTART] == 0x11;
    if (old_std_flow != new_std_flow)
        pkt_replace(p, PTY_TIOCPKT_DOSTOP | PTY_TIOCPKT_NOSTOP,
                    new_std_flow ? PTY_TIOCPKT_DOSTOP : PTY_TIOCPKT_NOSTOP);
    if ((old_lflag | nt.c_lflag) & PTY_EXTPROC)
        pkt_record(p, PTY_TIOCPKT_IOCTL);

    if (flush) {
        in_flush_locked(p);
        pkt_record(p, PTY_TIOCPKT_FLUSHREAD);
    }
    int old_ixon = !!(p->tios.c_iflag & PTY_IXON);
    int new_ixon = !!(nt.c_iflag & PTY_IXON);
    uint32_t old_mode = old_lflag & (PTY_ICANON | PTY_EXTPROC);
    uint32_t new_mode = nt.c_lflag & (PTY_ICANON | PTY_EXTPROC);
    p->tios = nt;
    p->ospeed = p->ispeed = baud_rate(nt.c_cflag);
    if (old_ixon && !new_ixon)
        do_start(p);

    if (old_mode != new_mode) {
        p->lnext = 0;
        p->erasing = 0;
        // Linux n_tty_set_termios pushes already-buffered bytes so they become readable.
        if (is_canon(p) && p->in_count > 0) {
            uint32_t last = (p->in_head - 1u) & PTY_N_TTY_MASK;
            if (!(p->in_flag[last] & (PTY_IN_EOL_F | PTY_IN_EOF_F))) {
                p->in_flag[last] |= PTY_IN_EOL_F;
                p->canon_lines++;
                p->line_len = 0;
            }
        }
    }
}

static int flush_selector_locked(struct pty_pair *p, int side, unsigned sel) {
    unsigned pktbits = 0;
    switch (sel) {
    case PTY_TCIFLUSH:
        pktbits = PTY_TIOCPKT_FLUSHREAD;
        break;
    case PTY_TCOFLUSH:
        pktbits = PTY_TIOCPKT_FLUSHWRITE;
        break;
    case PTY_TCIOFLUSH:
        pktbits = PTY_TIOCPKT_FLUSHREAD | PTY_TIOCPKT_FLUSHWRITE;
        break;
    default:
        return -PTY_EINVAL;
    }
    if (sel == PTY_TCIFLUSH || sel == PTY_TCIOFLUSH) {
        if (side == PTY_SIDE_SLAVE)
            in_flush_locked(p);
        else
            out_flush_locked(p);
    }
    if (sel == PTY_TCOFLUSH || sel == PTY_TCIOFLUSH) {
        if (side == PTY_SIDE_SLAVE)
            out_flush_locked(p);
        else
            in_flush_locked(p);
    }
    if (sel != PTY_TCOFLUSH) {
        p->lnext = 0;
        p->erasing = 0;
    }
    pkt_record(p, pktbits);
    return 0;
}

static int send_break_locked(struct pty_pair *p, struct pty_siglist *sl) {
    uint32_t iflag = p->tios.c_iflag;
    if (iflag & PTY_IGNBRK)
        return 0;
    if (iflag & PTY_BRKINT) {
        isig_action(p, PTY_SIGINT, sl);
        if (iflag & PTY_IXON)
            do_start(p);
        return 0;
    }
    unsigned need = (iflag & PTY_PARMRK) ? 3u : 1u;
    if (p->in_count + need > PTY_N_TTY_BUF_SIZE)
        return -PTY_EAGAIN;
    if (iflag & PTY_PARMRK) {
        in_push_locked(p, 0xff, 0);
        in_push_locked(p, 0, 0);
    }
    in_push_locked(p, 0, 0);
    return 0;
}

static void termios_from_termio(struct pty_termios *dst, const struct pty_termio *t) {
    dst->c_iflag = (dst->c_iflag & 0xffff0000u) | t->c_iflag;
    dst->c_oflag = (dst->c_oflag & 0xffff0000u) | t->c_oflag;
    dst->c_cflag = (dst->c_cflag & 0xffff0000u) | t->c_cflag;
    dst->c_lflag = (dst->c_lflag & 0xffff0000u) | t->c_lflag;
    dst->c_line = t->c_line;
    memcpy(dst->c_cc, t->c_cc, PTY_NCC);
}

static void termio_from_termios(struct pty_termio *dst, const struct pty_termios *t) {
    memset(dst, 0, sizeof *dst);
    dst->c_iflag = (uint16_t)t->c_iflag;
    dst->c_oflag = (uint16_t)t->c_oflag;
    dst->c_cflag = (uint16_t)t->c_cflag;
    dst->c_lflag = (uint16_t)t->c_lflag;
    dst->c_line = t->c_line;
    memcpy(dst->c_cc, t->c_cc, PTY_NCC);
}

static void termios2_from_termios(struct pty_termios2 *dst, const struct pty_termios *t,
                                  uint32_t ispeed, uint32_t ospeed) {
    dst->c_iflag = t->c_iflag;
    dst->c_oflag = t->c_oflag;
    dst->c_cflag = t->c_cflag;
    dst->c_lflag = t->c_lflag;
    dst->c_line = t->c_line;
    memcpy(dst->c_cc, t->c_cc, PTY_NCCS);
    dst->c_ispeed = ispeed;
    dst->c_ospeed = ospeed;
}
static void termios_from_termios2(struct pty_termios *dst, const struct pty_termios2 *t) {
    dst->c_iflag = t->c_iflag;
    dst->c_oflag = t->c_oflag;
    dst->c_cflag = t->c_cflag;
    dst->c_lflag = t->c_lflag;
    dst->c_line = t->c_line;
    memcpy(dst->c_cc, t->c_cc, PTY_NCCS);
}

long pty_core_ioctl(struct pty_core *core, const struct pty_handle *h, unsigned long cmd,
                    struct pty_ioctl_arg *arg, const struct pty_caller *caller) {
    if (!core || !arg)
        return -PTY_EINVAL;
    struct pty_handle hh = *h;
    struct pty_pair *p = pair_call_begin(&hh, 1); // pair lock held
    if (!p)
        return -PTY_EIO;
    long rc = 0;
    struct pty_siglist sl = {{0}, {0}, 0};

    switch (cmd) {
    case PTY_IOC_TCGETS:
        arg->tios = p->tios;
        break;
    case PTY_IOC_TCSETS:
        set_termios_locked(p, arg->tios, 0);
        break;
    case PTY_IOC_TCSETSW:
    case PTY_IOC_TCSETSF:
        set_termios_locked(p, arg->tios, cmd == PTY_IOC_TCSETSF);
        break;
    case PTY_IOC_TCGETS2:
        termios2_from_termios(&arg->tios2, &p->tios, p->ispeed, p->ospeed);
        break;
    case PTY_IOC_TCSETS2:
        termios_from_termios2(&arg->tios, &arg->tios2);
        set_termios_locked(p, arg->tios, 0);
        p->ispeed = arg->tios2.c_ispeed;
        p->ospeed = arg->tios2.c_ospeed;
        break;
    case PTY_IOC_TCSETSW2:
    case PTY_IOC_TCSETSF2:
        termios_from_termios2(&arg->tios, &arg->tios2);
        set_termios_locked(p, arg->tios, cmd == PTY_IOC_TCSETSF2);
        p->ispeed = arg->tios2.c_ispeed;
        p->ospeed = arg->tios2.c_ospeed;
        break;
    case PTY_IOC_TCGETA:
        termio_from_termios(&arg->termio, &p->tios);
        break;
    case PTY_IOC_TCSETA: {
        struct pty_termios nt = p->tios;
        termios_from_termio(&nt, &arg->termio);
        set_termios_locked(p, nt, 0);
        break;
    }
    case PTY_IOC_TCSETAW:
    case PTY_IOC_TCSETAF: {
        struct pty_termios nt = p->tios;
        termios_from_termio(&nt, &arg->termio);
        set_termios_locked(p, nt, cmd == PTY_IOC_TCSETAF);
        break;
    }
    case PTY_IOC_TIOCGWINSZ:
        arg->ws = p->ws;
        break;
    case PTY_IOC_TIOCSWINSZ:
        if (memcmp(&p->ws, &arg->ws, sizeof(p->ws)) != 0) {
            p->ws = arg->ws;
            if (p->fg_pgid > 0)
                sig_push(p, &sl, PTY_SIGWINCH);
        }
        break;
    case PTY_IOC_TIOCGPTN:
        if (h->side != PTY_SIDE_MASTER)
            rc = -PTY_ENOTTY;
        else
            arg->uval = p->index;
        break;
    case PTY_IOC_TIOCSPTLCK:
        if (h->side != PTY_SIDE_MASTER)
            rc = -PTY_ENOTTY;
        else
            p->locked = arg->val ? 1 : 0;
        break;
    case PTY_IOC_TIOCGPTLCK:
        if (h->side != PTY_SIDE_MASTER)
            rc = -PTY_ENOTTY;
        else
            arg->val = p->locked ? 1 : 0;
        break;
    case PTY_IOC_TIOCPKT:
        if (h->side != PTY_SIDE_MASTER) {
            rc = -PTY_ENOTTY;
        } else {
            int en = arg->val != 0;
            if (en && !p->pktmode)
                p->pktstatus = 0;
            p->pktmode = en;
            if (!en)
                p->pktstatus = 0;
        }
        break;
    case PTY_IOC_TIOCGPKT:
        if (h->side != PTY_SIDE_MASTER)
            rc = -PTY_ENOTTY;
        else
            arg->val = p->pktmode ? 1 : 0;
        break;
    case PTY_IOC_TIOCEXCL:
        p->excl = 1;
        break;
    case PTY_IOC_TIOCNXCL:
        p->excl = 0;
        break;
    case PTY_IOC_TIOCGEXCL:
        arg->val = p->excl ? 1 : 0;
        break;
    case PTY_IOC_TCXONC:
        switch (arg->val) {
        case PTY_TCOOFF:
            p->tco_stopped = 1;
            break;
        case PTY_TCOON:
            if (p->tco_stopped) {
                p->tco_stopped = 0;
                if (!flow_stopped(p))
                    pkt_replace(p, PTY_TIOCPKT_STOP, PTY_TIOCPKT_START);
            }
            break;
        case PTY_TCIOFF: {
            unsigned char ch = p->tios.c_cc[PTY_VSTOP];
            if (ch) {
                if (h->side == PTY_SIDE_SLAVE) {
                    if (out_push_locked(p, ch))
                        rc = -PTY_EAGAIN;
                } else {
                    do_stop(p);
                }
            }
            break;
        }
        case PTY_TCION: {
            unsigned char ch = p->tios.c_cc[PTY_VSTART];
            if (ch) {
                if (h->side == PTY_SIDE_SLAVE) {
                    if (out_push_locked(p, ch))
                        rc = -PTY_EAGAIN;
                } else {
                    do_start(p);
                }
            }
            break;
        }
        default:
            rc = -PTY_EINVAL;
            break;
        }
        break;
    case PTY_IOC_TCFLSH:
        rc = flush_selector_locked(p, h->side, (unsigned)arg->val);
        break;
    case PTY_IOC_TCSBRK:
        if (arg->val == 0)
            rc = send_break_locked(p, &sl);
        break;
    case PTY_IOC_TCSBRKP:
        rc = send_break_locked(p, &sl);
        break;
    case PTY_IOC_TIOCSBRK:
        rc = send_break_locked(p, &sl);
        break;
    case PTY_IOC_TIOCCBRK:
        break;
    case PTY_IOC_TIOCSIG:
        if (arg->val != PTY_SIGINT && arg->val != PTY_SIGQUIT && arg->val != PTY_SIGTSTP) {
            rc = -PTY_EINVAL;
        } else {
            sig_push(p, &sl, arg->val);
        }
        break;
    case PTY_IOC_TIOCSTI: {
        unsigned char ch = (unsigned char)(arg->val & 0xff);
        int ok = ldisc_receive_byte(p, ch, &sl);
        rc = ok ? 0 : -PTY_EAGAIN;
        break;
    }
    case PTY_IOC_FIONREAD: {
        int v = h->side == PTY_SIDE_MASTER ?
                ((p->pktmode && p->pktstatus) ? 1 :
                 (p->pktmode && p->out_count) ? (int)p->out_count + 1 : (int)p->out_count) :
                slave_inq_locked(p);
        arg->val = v;
        break;
    }
    case PTY_IOC_TIOCOUTQ:
        // Linux N_TTY reports the driver's private transmit backlog.
        // PTYs transfer directly to the peer receive ring (see FIONREAD).
        arg->val = 0;
        break;
    case PTY_IOC_TIOCGSOFTCAR:
        arg->val = (p->tios.c_cflag & PTY_CLOCAL) ? 1 : 0;
        break;
    case PTY_IOC_TIOCSSOFTCAR:
        if (arg->uval)
            p->tios.c_cflag |= PTY_CLOCAL;
        else
            p->tios.c_cflag &= ~PTY_CLOCAL;
        break;
    case PTY_IOC_TIOCGETD:
        arg->val = PTY_N_TTY;
        break;
    case PTY_IOC_TIOCSETD:
        if (arg->val != PTY_N_TTY)
            rc = -PTY_EINVAL;
        break;
    case PTY_IOC_TIOCSCTTY: {
        if (!caller || caller->sid <= 0) {
            rc = -PTY_EPERM;
            break;
        }
        if (p->session_sid && p->session_sid != caller->sid) {
            if (arg->val != 1 || !caller->capable) {
                rc = -PTY_EPERM;
                break;
            }
        }
        p->session_sid = caller->sid;
        p->fg_pgid = caller->pgid > 0 ? caller->pgid : caller->sid;
        break;
    }
    case PTY_IOC_TIOCGPGRP:
        if (h->side == PTY_SIDE_SLAVE && !p->fg_pgid && !p->session_sid)
            rc = -PTY_ENOTTY;
        else
            arg->pgrp = p->fg_pgid;
        break;
    case PTY_IOC_TIOCSPGRP:
        if (arg->pgrp < 0) {
            rc = -PTY_EINVAL;
        } else if (arg->pgrp == 0) {
            rc = -PTY_ESRCH;
        } else if (!p->session_sid && (!caller || !caller->sid)) {
            rc = -PTY_ENOTTY;
        } else {
            p->fg_pgid = arg->pgrp;
        }
        break;
    case PTY_IOC_TIOCGSID:
        if (!p->session_sid)
            rc = -PTY_ENOTTY;
        else
            arg->sid = p->session_sid;
        break;
    case PTY_IOC_TIOCNOTTY:
        if (h->side == PTY_SIDE_MASTER) {
            rc = -PTY_ENOTTY;
        } else if (!p->session_sid || (caller && caller->sid && caller->sid != p->session_sid)) {
            rc = -PTY_ENOTTY;
        } else {
            p->session_sid = 0;
            p->fg_pgid = 0;
        }
        break;
    case PTY_IOC_TIOCVHANGUP:
        p->slave_hungup = 1;
        if (p->fg_pgid > 0) {
            sig_push(p, &sl, PTY_SIGHUP);
            sig_push(p, &sl, PTY_SIGCONT);
        }
        break;
    case PTY_IOC_FIONBIO:
    case PTY_IOC_FIOASYNC:
        rc = -PTY_ENOSYS; // runner generic descriptor handling
        break;
    case PTY_IOC_TIOCMGET:
    case PTY_IOC_TIOCLINUX:
    case PTY_IOC_TIOCCONS:
        rc = -PTY_ENOTTY;
        break;
    default:
        rc = -PTY_ENOTTY;
        break;
    }
    publish_ready_locked(p);
    spin_release(&p->lock);
    dispatch_sigs(core, &sl);
    notify_pair(core, p);
    pair_call_end(core, p);
    return rc;
}

void pty_core_set_pktstatus(struct pty_core *core, const struct pty_handle *h, unsigned bits) {
    if (!core || !h)
        return;
    struct pty_pair *p = pair_call_begin(h, 1);
    if (!p)
        return;
    p->pktstatus |= (uint8_t)bits;
    publish_ready_locked(p);
    spin_release(&p->lock);
    notify_pair(core, p);
    pair_call_end(core, p);
}

void pty_core_hangup(struct pty_core *core, const struct pty_handle *h) {
    if (!core || !h || !h->pair)
        return;
    struct pty_pair *p = pair_call_begin(h, 1);
    if (!p)
        return;
    struct pty_siglist sl = {{0}, {0}, 0};
    p->slave_hungup = 1;
    if (p->fg_pgid > 0) {
        sig_push(p, &sl, PTY_SIGHUP);
        sig_push(p, &sl, PTY_SIGCONT);
    }
    publish_ready_locked(p);
    spin_release(&p->lock);
    dispatch_sigs(core, &sl);
    notify_pair(core, p);
    pair_call_end(core, p);
}

static int cmp_uint(unsigned a, unsigned b) {
    return a < b ? -1 : a > b;
}

int pty_core_list_indices(struct pty_core *core, unsigned instance_id,
                          unsigned *out_indices, unsigned cap) {
    if (!core || !out_indices || !cap)
        return 0;
    spin_acquire(&core->table_lock);
    unsigned n = 0;
    for (unsigned pass = 0; pass < 2; ++pass) {
        unsigned lim = pass == 0 ? PTY_MAX_PAIRS : PTY_MAX_EXTRA_PAIRS;
        for (unsigned i = 0; i < lim && n < cap; ++i) {
            struct pty_pair *p = pass == 0 ? core->slots[i] : core->extra[i];
            if (!p || p->instance_id != instance_id)
                continue;
            spin_acquire(&p->lock);
            int vis = p->used == 1 && p->node_visible;
            unsigned idx = p->index;
            spin_release(&p->lock);
            if (vis)
                out_indices[n++] = idx;
        }
    }
    spin_release(&core->table_lock);
    for (unsigned i = 1; i < n; ++i) {
        unsigned v = out_indices[i], j = i;
        while (j > 0 && cmp_uint(out_indices[j - 1], v) > 0) {
            out_indices[j] = out_indices[j - 1];
            j--;
        }
        out_indices[j] = v;
    }
    return (int)n;
}
