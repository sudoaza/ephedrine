// SPDX-License-Identifier: GPL-2.0
/*
 * Ephedrine validation fixture. Benign and lab-only.
 *
 * Reproduces four detector-relevant kernel behaviours from the rootkit corpus
 * with no payload:
 *   - T1 (Diamorphine/KoviD): removes itself from the kernel module list
 *     (list_del). Stays visible in /sys/module as a cross-view target.
 *   - T6 (KoviD/PUMAKIT): attaches a no-op ftrace callback to tcp4_seq_show.
 *   - T7 (Diamorphine): registers a no-op kprobe on vfs_read.
 *   - T12 (Reptile/PUMAKIT): spawns /bin/sleep from kernel context via
 *     call_usermodehelper (kthreadd-lineage target).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kmod.h>
#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <linux/string.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Ephedrine lab fixture: T1/T6/T7/T12 benign kernel behaviours");

static char *umh_argv[] = { "/bin/sleep", "600", NULL };
static char *umh_envp[] = { "PATH=/usr/bin:/bin", NULL };

static char eph_ftrace_target[] = "tcp4_seq_show";

static void eph_ftrace_cb(unsigned long ip, unsigned long parent_ip,
			  struct ftrace_ops *op, struct ftrace_regs *fregs)
{
	/* Intentionally empty: the registered callback itself is the fixture. */
}

static struct ftrace_ops eph_ops = {
	.func = eph_ftrace_cb,
};

static int eph_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
	return 0;
}

static struct kprobe eph_kp = {
	.symbol_name = "vfs_read",
	.pre_handler = eph_kprobe_pre,
};

static int __init eph_testhide_init(void)
{
	int ret;

	list_del(&THIS_MODULE->list);
	pr_info("eph_testhide: hidden from module list\n");
	call_usermodehelper(umh_argv[0], umh_argv, umh_envp, UMH_NO_WAIT);

	ret = ftrace_set_filter(&eph_ops, eph_ftrace_target, strlen(eph_ftrace_target), 0);
	if (ret) {
		pr_err("eph_testhide: ftrace_set_filter failed: %d\n", ret);
		return ret;
	}
	ret = register_ftrace_function(&eph_ops);
	if (ret) {
		pr_err("eph_testhide: register_ftrace_function failed: %d\n", ret);
		return ret;
	}
	ret = register_kprobe(&eph_kp);
	if (ret) {
		pr_err("eph_testhide: register_kprobe failed: %d\n", ret);
		unregister_ftrace_function(&eph_ops);
		return ret;
	}
	return 0;
}

static void __exit eph_testhide_exit(void)
{
	/* Not reached in the validation flow: the fixture is never unloaded. */
	unregister_kprobe(&eph_kp);
	unregister_ftrace_function(&eph_ops);
}

module_init(eph_testhide_init);
module_exit(eph_testhide_exit);
