// SPDX-License-Identifier: GPL-2.0-only
// Appended to the original single-frame device code by boot-detector.sh.
// No partition, recovery, watchdog, or reboot backend is registered.
static DEFINE_MUTEX(stage_lock);
static bool detector_enabled;
static enum boot_stage observed_stage = INVALID_STAGE;

static long fl_stage_notify(struct file *file, void __user *arg)
{
	struct bootfail_notify_data request;

	if (copy_from_user(&request, arg, sizeof(request)))
		return -EFAULT;
	if (request.magic != NOTIFY_RECV_MAGIC)
		return -EFAULT;
	if (request.state == BBOX_NOTIFY)
		return -EOPNOTSUPP;
	if (bootfail_dev.filep && bootfail_dev.filep != file)
		return -EBUSY;
	if (!bootfail_dev.filep && request.state != INIT_SAVE_LOG)
		return -EPERM;
	if (copy_to_user(arg, &notify_handle_data, sizeof(notify_handle_data)))
		return -EFAULT;
	if (request.state == INIT_SAVE_LOG)
		WRITE_ONCE(bootfail_dev.filep, file);
	WRITE_ONCE(notify_handle_data.state, INVALID);
	return 0;
}

static long fl_stage_command(struct file *file, unsigned int cmd, void __user *arg)
{
	enum boot_stage stage;
	int enabled;

	switch (cmd) {
	case BOOT_DETECTOR_ENABLE_CTRL:
		if (copy_from_user(&enabled, arg, sizeof(enabled)))
			return -EFAULT;
		detector_enabled = !!enabled;
		return 0;
	case BOOTFAIL_NOTIFY:
		return fl_stage_notify(file, arg);
	case GET_BOOT_STAGE:
		if (!detector_enabled)
			return -EPERM;
		return copy_to_user(arg, &observed_stage, sizeof(observed_stage)) ? -EFAULT : 0;
	case SET_BOOT_STAGE:
		if (!detector_enabled)
			return -EPERM;
		if (copy_from_user(&stage, arg, sizeof(stage)))
			return -EFAULT;
		if (stage == INVALID_STAGE || (unsigned int)stage > BOOT_SUCC_STAGE)
			return -EINVAL;
		/* Follow the monotonic check in core/boot_detector.c. */
		if (observed_stage >= stage && observed_stage != BOOT_SUCC_STAGE)
			return 0;
		observed_stage = stage;
		if (stage == BOOT_SUCC_STAGE) {
			WRITE_ONCE(notify_handle_data.state, NORMAL_COMPLETED);
			wake_up_all(&bootfail_dev.wq);
		}
		return 0;
	case GET_BFI_DEV_PATH:
		return -ENODEV;
	default:
		return -EOPNOTSUPP;
	}
}

long boot_detector_ioctl(struct file *file, unsigned int cmd, unsigned long arg,
			 unsigned int *is_used)
{
	long rc;

	/* hievent shares this ioctl path with memcheck and zrhung. */
	*is_used = 0;
	if (!is_cmd_of_stage(cmd) && !is_cmd_of_ioctl_others(cmd) &&
	    !is_cmd_of_boot_timer(cmd) && !is_cmd_of_action_timer(cmd)
#ifdef CONFIG_SHUT_DETECTOR
	    && cmd != SET_REBOOT && cmd != SET_SHUT_STAGE && cmd != GET_SHUT_STAGE
	    && cmd != PROCESS_SHUTFAIL && cmd != GET_SFI_DEV_PATH && cmd != GET_SFI_DEV_OFFSET
#endif
	    )
		return 0;
	*is_used = 1;
	if (!arg || !file)
		return -EINVAL;
	mutex_lock(&stage_lock);
	rc = fl_stage_command(file, cmd, (void __user *)arg);
	mutex_unlock(&stage_lock);
	return rc;
}
