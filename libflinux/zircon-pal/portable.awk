# Start with the vendor object selection and omit hardware that needs Huawei
# board firmware, device trees or HongMeng-only service entry points.
/^samples\/ldk\// || /^platform_source\// { next }
# Both QEMU virtio and the board VMO provider own their block device.
# The Huawei UFS host requires out-of-tree platform callbacks.
/^drivers\/ufs\// { next }
/^drivers\/(gpu|video|communication|kill_info_detector|platform_drivers|huawei_platform|devkit|hwpower|hwnet|hwsensors|hwusb|hisi|hwbootfail|connectivity|armpc_platform)\// { next }
$0 == "drivers/rpmsg/%" { print "drivers/rpmsg/rpmsg_core.o"; next }
{ print }
