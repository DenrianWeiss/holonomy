"""Project only the optional physical userdata row out of the QEMU board view."""


def board_fstab(source):
    rows = source.splitlines(keepends=True)
    userdata = [(i, fields) for i, line in enumerate(rows)
                if len(fields := line.split(b'#', 1)[0].split()) >= 2 and fields[1] == b'/data']
    if len(userdata) != 1:
        return None
    i, fields = userdata[0]
    if (len(fields) != 5 or fields[2] != b'hmfs' or
            fields[0] != b'/dev/block/platform/b0000000.hi_pcie/by-name/userdata' or
            b'required' in fields[4].split(b',')):
        return None
    rows[i] = b'# /data provided by QEMU workspace and volume hub\n'
    return b''.join(rows)
