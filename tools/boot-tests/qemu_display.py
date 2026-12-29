"""Select the QEMU display independently of serial and QMP capture."""
def integrated_size(base):
    mode = (base / 'integrated-display.h').read_text().strip()
    return {'#define FL_GUIDE_DISPLAY 0': (1024, 600),
            '#define FL_GUIDE_DISPLAY 1': (2560, 1440),
            '#define FL_GUIDE_DISPLAY 2': (1920, 1080)}[mode]


def graphics_args(name, *, window, capture, virtgpu, size=(1024, 600)):
    if not window and not capture:
        return ['-nographic']
    device = f'virtio-gpu-device,xres={size[0]},yres={size[1]}' if virtgpu else 'ramfb'
    args = ['-device', device, '-display', 'cocoa' if window else 'none']
    if capture:
        args.extend(['-serial', 'file:' + name + '.log', '-qmp', 'stdio'])
    else:
        args.extend(['-serial', 'stdio'])
    return args


def input_args(pointer='mouse', mouse_scale='100'):
    # The commercial mouse normalizer requests relative unaccelerated deltas.
    # Keep an independent touchscreen for direct, pixel-addressed interactions.
    if pointer not in ('mouse', 'tablet'):
        raise ValueError('FL_QEMU_POINTER must be mouse or tablet')
    device = f'virtio-{pointer}-device'
    if pointer == 'mouse':
        if not mouse_scale.isascii() or not mouse_scale.isdecimal() or not 1 <= int(mouse_scale) <= 400:
            raise ValueError('FL_MOUSE_SCALE must be an integer percentage from 1 to 400')
        # Virtio-input exposes the QEMU virtual device serial as ID_SERIAL.
        # Real devices and QEMU instances without an override keep raw deltas.
        if int(mouse_scale) != 100:
            device += f',serial=fl-mouse-pct-{int(mouse_scale)}'
    return ['-device', 'virtio-keyboard-device', '-device', device,
            '-device', 'virtio-multitouch-device']
