#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Only in the disposable 6.6 tree. HM defers net_ns_init to pure_initcall
# but VFS takes references to init_net during early shmem mounts.
set -eu
grep -qx CONFIG_NET_NS=y .config
src=samples/ldk/netns/netns.c
target=net/core/net_namespace.c
grep -q '^INIT_VENDOR_HOOK(ldk_vh_initnet_refcount_init,' "$src"
sed -n '/^static void hook_initnet_refcount_init(/,/^INIT_VENDOR_HOOK(ldk_vh_initnet_refcount_init,/p' "$src" >>"$target"
grep -q '^INIT_VENDOR_HOOK(ldk_vh_initnet_refcount_init,' "$target"

# The LDK procfs bridge normally sends directories to an HM service.
# Zircon runs native Linux procfs inside liblinux. Build /proc/net once,
# for init_net only. Other namespaces keep their private Linux PDE anchors.
grep -q 'proc_mkdir("net", NULL);' arch/liblinux/kernel/setup.c
sed -i '/ldk don.*self\/net/d; /proc_mkdir("net", NULL);/d' arch/liblinux/kernel/setup.c
file=fs/proc/proc_net.c
grep -q 'trace_ldk_vh_proc_net_register(net, netd, &err);' "$file"
sed -i '
    /proc_symlink("net", NULL, "self\/net");/d
    /static __net_init int proc_net_ns_init(/,/^}/ {
        /netd = kmem_cache_zalloc/i\
	if (net_eq(net, &init_net)) {\
		netd = proc_mkdir_data("net", 0, NULL, net);\
		if (!netd)\
			goto out;\
		goto add_stat;\
	}
        /trace_ldk_vh_proc_net_register(net, netd, &err);/,/goto free_net;/d
        /err = -EEXIST;/i\
add_stat:
        /pde_free(netd);/c\
	if (net_eq(net, &init_net))\
		proc_remove(netd);\
	else\
		pde_free(netd);
    }
    /static __net_exit void proc_net_ns_exit(/,/^}/ {
        /pde_free(net->proc_net);/c\
	if (net_eq(net, &init_net))\
		proc_remove(net->proc_net);\
	else\
		pde_free(net->proc_net);
    }
' "$file"
if grep -q 'trace_ldk_vh_proc_net_register' "$file"; then exit 1; fi
grep -q '^add_stat:' "$file"
grep -q 'proc_mkdir_data("net", 0, NULL, net)' "$file"
