/*
    drv_main.c — /dev/tee_enclave 的字符设备与模块装载

    SPDX-License-Identifier: MIT
*/

#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>

#include "drv_internal.h"
#include "tee_enclave_drv.h"

#define DEVICE_NAME "tee_enclave"

static const struct file_operations tee_fops = {
	.owner			= THIS_MODULE,
	.unlocked_ioctl = tee_ioctl,
};

static struct miscdevice tee_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = DEVICE_NAME,
	.fops  = &tee_fops,
};

/// init
static int __init tee_init(void) {
	int rc = misc_register(&tee_miscdev);
	if (rc) {
		pr_err("tee_enclave: misc_register failed: %d\n", rc);
	} else {
		pr_info("tee_enclave: /dev/%s registered\n", DEVICE_NAME);
	}
	return rc;
}

/// exit
static void __exit tee_exit(void) {
	misc_deregister(&tee_miscdev);
	pr_info("tee_enclave: unloaded\n");
}

module_init(tee_init);
module_exit(tee_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("Abydos Lab");
MODULE_DESCRIPTION("TEE enclave driver interacting with sbi");
