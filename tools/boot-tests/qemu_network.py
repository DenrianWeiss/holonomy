"""Optional virtio-mmio NIC for integrated boots. No forwarded host ports."""


def network_args(mode, integrated, smoke):
    if mode == 'none':
        return ['-nic', 'none']
    if not integrated or mode not in ('isolated', 'nat'):
        raise ValueError('FL_VNET requires integrated boot and none, isolated or nat')
    if smoke and mode != 'isolated':
        raise ValueError('Network smoke tests require the isolated DHCP server')
    restriction = ',restrict=on,ipv6=off' if mode == 'isolated' else ''
    return ['-nic', 'none', '-netdev', 'user,id=flnet' + restriction,
            '-device', 'virtio-net-device,netdev=flnet,mac=52:54:00:46:4c:01']


def omit_wlan(env):
    """Keep the old offline setting isolated. Wired-only desktops opt in."""
    mode = env.get('FL_VNET')
    return ((mode == 'isolated' and env.get('FL_OOBE_OFFLINE') == '1') or
            (mode in ('nat', 'isolated') and env.get('FL_OOBE_ETHERNET_ONLY') == '1'))
