// SPDX-License-Identifier: GPL-2.0-only
// Bridge Linux input devices to Huawei's original screen watchpoint notifiers.
#include <linux/init.h>
#include <linux/input.h>
#include <linux/slab.h>
#include <platform_include/basicplatform/linux/keypad.h>
#include <platform_include/basicplatform/linux/keypad_pmic_event.h>
#include <platform_include/basicplatform/linux/powerkey_event.h>

struct fl_keys {
    struct input_handle handle;
    unsigned long down;
};

static atomic_t held[3] = { ATOMIC_INIT(0), ATOMIC_INIT(0), ATOMIC_INIT(0) };

int pmic_gpio_key_vol_updown_press_get(void)
{
    return (atomic_read(&held[0]) ? BIT(VOL_DOWN_BIT) : 0) |
           (atomic_read(&held[1]) ? BIT(VOL_UP_BIT) : 0);
}

static void transition(struct fl_keys *keys, unsigned int index, bool pressed)
{
    if (pressed) {
        if (test_and_set_bit(index, &keys->down) ||
            atomic_inc_return(&held[index]) != 1)
            return;
    } else if (!test_and_clear_bit(index, &keys->down) ||
               !atomic_dec_and_test(&held[index])) {
        return;
    }
    if (index == 2)
        call_powerkey_notifiers(pressed ? PRESS_KEY_DOWN : PRESS_KEY_UP, NULL);
    else if (index == 1)
        keypad_pmic_call_notifiers(pressed ? KEYPAD_PMIC_UP_PRESS : KEYPAD_PMIC_UP_RELEASE, NULL);
    else
        keypad_pmic_call_notifiers(pressed ? KEYPAD_PMIC_DOWN_PRESS : KEYPAD_PMIC_DOWN_RELEASE, NULL);
}

static void key_event(struct input_handle *h, unsigned int type, unsigned int code, int value)
{
    if (type != EV_KEY || (value != 0 && value != 1))
        return;
    switch (code) {
    case KEY_VOLUMEDOWN: transition(h->private, 0, value); break;
    case KEY_VOLUMEUP: transition(h->private, 1, value); break;
    case KEY_POWER: transition(h->private, 2, value); break;
    }
}

static int key_connect(struct input_handler *handler, struct input_dev *dev,
                       const struct input_device_id *id)
{
    struct fl_keys *keys;
    int rc;

    if (!test_bit(KEY_POWER, dev->keybit) && !test_bit(KEY_VOLUMEUP, dev->keybit) &&
        !test_bit(KEY_VOLUMEDOWN, dev->keybit))
        return -ENODEV;
    keys = kzalloc(sizeof(*keys), GFP_KERNEL);
    if (!keys)
        return -ENOMEM;
    keys->handle.dev = dev;
    keys->handle.handler = handler;
    keys->handle.name = "zircon-screen-keys";
    keys->handle.private = keys;
    rc = input_register_handle(&keys->handle);
    if (!rc) {
        rc = input_open_device(&keys->handle);
        if (!rc)
            return 0;
        input_unregister_handle(&keys->handle);
    }
    kfree(keys);
    return rc;
}

static void key_disconnect(struct input_handle *handle)
{
    struct fl_keys *keys = handle->private;
    unsigned int i;

    input_close_device(handle);
    input_unregister_handle(handle);
    for (i = 0; i < ARRAY_SIZE(held); ++i)
        transition(keys, i, false);
    kfree(keys);
}

static const struct input_device_id key_ids[] = {
    { .flags = INPUT_DEVICE_ID_MATCH_EVBIT, .evbit = { BIT_MASK(EV_KEY) } },
    { }
};
static struct input_handler key_handler = {
    .event = key_event,
    .connect = key_connect,
    .disconnect = key_disconnect,
    .name = "zircon-screen-keys",
    .id_table = key_ids,
};

static int __init fl_input_keys_init(void)
{
    return input_register_handler(&key_handler);
}
late_initcall(fl_input_keys_init);
