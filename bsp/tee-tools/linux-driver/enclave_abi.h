/*
    enclave_abi.h — /dev/tee_enclave 的 ABI 声明

    本头文件声明驱动使用的 SBI 调用号、ioctl 命令号与参数结构体; 各命令的
    实现位于 ioctl/ 下的同名文件.

    SPDX-License-Identifier: MIT
 */

#ifndef TEE_ENCLAVE_ABI_H
#define TEE_ENCLAVE_ABI_H

#include <linux/ioctl.h>

/* 飞地扩展调用号, 按固件 enclave_ext/enclave_api 的分组排列. */
#define SBI_ENCLAVE_EXT_ID 0x20221222ULL

/* basic/ */
#define SBI_ENCLAVE_EXT_CREATE			  400
#define SBI_ENCLAVE_EXT_ENTER			  401
#define SBI_ENCLAVE_EXT_SHUTDOWN		  403
#define SBI_ENCLAVE_EXT_SUSPEND			  404
#define SBI_ENCLAVE_EXT_RESUME			  405
#define SBI_ENCLAVE_EXT_GET_ENCLAVE_ID	  407
#define SBI_ENCLAVE_EXT_GET_AVAILABLE_MEM 409

/* host_req/ */
#define SBI_ENCLAVE_EXT_REQUEST_SHUTDOWN 410

/* ext_mod/ */
#define SBI_ENCLAVE_EXT_MODULE_REQ	503
#define SBI_ENCLAVE_EXT_MODULE_SIZE 504
#define SBI_ENCLAVE_EXT_MODULE_IMG	505

/* capacity queries */
#define SBI_ENCLAVE_EXT_GET_CAPACITY	511
#define SBI_ENCLAVE_EXT_GET_SHARED_CODE 512

/* as_one/ */
#define SBI_ENCLAVE_EXT_AS_ONE_BEGIN	514
#define SBI_ENCLAVE_EXT_AS_ONE_ADD			515
#define SBI_ENCLAVE_EXT_AS_ONE_ENTER		516
#define SBI_ENCLAVE_EXT_AS_ONE_QUERY		517
#define SBI_ENCLAVE_EXT_AS_ONE_MANIFEST 518
#define SBI_ENCLAVE_EXT_AS_ONE_VERDICT		519
#define SBI_ENCLAVE_EXT_AS_ONE_ITEM			520
#define SBI_ENCLAVE_EXT_MEM_FREE			521

/* batch/ */
#define SBI_ENCLAVE_EXT_BATCH_BEGIN	  540
#define SBI_ENCLAVE_EXT_BATCH_ADD	  541
#define SBI_ENCLAVE_EXT_BATCH_COMMIT  542
#define SBI_ENCLAVE_EXT_BATCH_ITEM	  543
#define SBI_ENCLAVE_EXT_BATCH_WAIT	  544
#define SBI_ENCLAVE_EXT_BATCH_RESULT  545
#define SBI_ENCLAVE_EXT_BATCH_RELEASE 546
#define SBI_ENCLAVE_EXT_ENCLAVE_RUN	  547

/* Linux TEE 驱动调用号及魔数声明. */
#define TEE_IOC_MAGIC 'T'

/* basic/ */
#define TEE_IOC_CREATE _IOWR(TEE_IOC_MAGIC, 0, struct tee_create_args)
#define TEE_IOC_ENTER  _IOWR(TEE_IOC_MAGIC, 1, struct tee_run_args)
#define TEE_IOC_GET_ENCLAVE_ID                                                    \
	_IOR(TEE_IOC_MAGIC, 2, unsigned long long)
#define TEE_IOC_GET_AVAILABLE_MEM                                                 \
	_IOR(TEE_IOC_MAGIC, 3, struct tee_mem_info)
#define TEE_IOC_SUSPEND	 _IOW(TEE_IOC_MAGIC, 4, struct tee_token_args)
#define TEE_IOC_RESUME	 _IOWR(TEE_IOC_MAGIC, 5, struct tee_run_args)
#define TEE_IOC_SHUTDOWN _IOW(TEE_IOC_MAGIC, 6, struct tee_token_args)

/* host_req/ */
#define TEE_IOC_REQUEST_SHUTDOWN                                                  \
	_IOWR(TEE_IOC_MAGIC, 7, struct tee_token_args)

/* ext_mod/ */
#define TEE_IOC_MODULE_REQ	_IOWR(TEE_IOC_MAGIC, 9, struct tee_module_args)
#define TEE_IOC_MODULE_SIZE _IOWR(TEE_IOC_MAGIC, 10, struct tee_module_args)
#define TEE_IOC_MODULE_IMG	_IOWR(TEE_IOC_MAGIC, 11, struct tee_module_args)

/* capacity queries */
#define TEE_IOC_GET_CAPACITY	_IOR(TEE_IOC_MAGIC, 12, struct tee_capacity)
#define TEE_IOC_GET_SHARED_CODE _IOR(TEE_IOC_MAGIC, 13, struct tee_shared_code)

/* as_one/ */
#define TEE_IOC_AS_ONE_BEGIN                                                     \
	_IOW(TEE_IOC_MAGIC, 14, struct tee_as_one_begin_args)
#define TEE_IOC_AS_ONE_ADD                                                       \
	_IOWR(TEE_IOC_MAGIC, 15, struct tee_as_one_add_args)
#define TEE_IOC_AS_ONE_QUERY                                                     \
	_IOWR(TEE_IOC_MAGIC, 16, struct tee_as_one_query_args)
#define TEE_IOC_AS_ONE_ENTER                                                     \
	_IOWR(TEE_IOC_MAGIC, 17, struct tee_as_one_enter_args)

/* batch/ */
#define TEE_IOC_ENCLAVE_RUN _IO(TEE_IOC_MAGIC, 18)
#define TEE_IOC_BATCH_BEGIN                                                      \
	_IOWR(TEE_IOC_MAGIC, 19, struct tee_batch_create_args)
#define TEE_IOC_BATCH_ADD                                                        \
	_IOWR(TEE_IOC_MAGIC, 20, struct tee_batch_add_args)
#define TEE_IOC_BATCH_COMMIT                                                     \
	_IOWR(TEE_IOC_MAGIC, 21, struct tee_batch_id_args)
#define TEE_IOC_BATCH_ITEM                                                       \
	_IOWR(TEE_IOC_MAGIC, 22, struct tee_batch_item_args)
#define TEE_IOC_BATCH_WAIT _IOW(TEE_IOC_MAGIC, 23, struct tee_batch_id_args)
#define TEE_IOC_BATCH_RESULT                                                     \
	_IOWR(TEE_IOC_MAGIC, 24, struct tee_batch_result_args)
#define TEE_IOC_BATCH_RELEASE _IOW(TEE_IOC_MAGIC, 25, struct tee_batch_id_args)

/* argv 长度上限: 防止超大 argc 或超长字符串作为恶意输入. */
#define TEE_MAX_ARGC	  128
#define TEE_MAX_ARGSTRLEN 4096

/* 飞地扩展专用的两个 SBI 错误码, 取值与固件的 enclave_types.h 一致.
   两者都不在asm/sbi.h 内故需要在此定义. */
#define SBI_ERR_ENCLAVE_QUEUE_FULL (-15)
#define SBI_ERR_ENCLAVE_GONE	   (-16)

/*
 * 模块请求的类别, 与 M 模式 ENCLAVE_MODULE_KIND_ 及用户态 tee_module_kind 对应.
 */
#define TEE_MODULE_KIND_NONE 0
#define TEE_MODULE_KIND_SIZE 1
#define TEE_MODULE_KIND_LOAD 2

/* 模块编号取该值表示无挂起请求. */
#define TEE_MODULE_ID_NONE 0xFFFFFFFFULL

struct tee_mem_info {
	unsigned long long free_total;
	unsigned long long max_contiguous;
};

/* 511 号调用的结果. 内核的 sbi_ecall 只取回 a0 与 a1, 故本结构只含这两项;
 * 空闲分区与最长连续空闲分区另由 TEE_IOC_GET_AVAILABLE_MEM 给出. */
struct tee_capacity {
	unsigned long long free_slots;
	unsigned long long total_slots;
};

/* 512 号调用的结果: 共享代码段的物理基址与字节数. 共享代码段建立之前两者为 0. */
struct tee_shared_code {
	unsigned long long pa;
	unsigned long long len;
};

/* 514: 建立批次. 清单是经 attestation 私钥签名的字节块, 占一件数据类分区. */
struct tee_as_one_begin_args {
	unsigned long long enclave_id;
	unsigned long long token;
	unsigned long long count;
	unsigned long long manifest_ptr;
	unsigned long long manifest_len;
};

/* 515: 交付一项. index 为出参; argv 的序列化方式与 ENTER 相同. */
struct tee_as_one_add_args {
	unsigned long long enclave_id;
	unsigned long long token;
	unsigned long long payload_ptr;
	unsigned long long payload_size;
	unsigned long long argv_ptr;
	unsigned long long argc;
	unsigned long long index;
};

/* 517: 查询一项. state 取 0 表示空槽、1 表示已暂存、2 表示已通过校验. */
struct tee_as_one_query_args {
	unsigned long long enclave_id;
	unsigned long long index;
	unsigned long long state;
	unsigned long long pa;
};

/* 516: 进入交付完毕的批次. exit_code 为出参, ioctl 返回值携带运行状态. */
struct tee_as_one_enter_args {
	unsigned long long enclave_id;
	unsigned long long token;
	unsigned long long exit_code;
};

/* {enclave_id, token} 由 ENTER(401)、SUSPEND(404)、SHUTDOWN(403)、RESUME(405)
 * 与 REQUEST_SHUTDOWN(410) 共用, 两者均为入参, 令牌由 M 模式比对后才执行.
 *
 * 创建飞地时令牌经 struct tee_create_args 提交, 新飞地编号由该结构的
 * enclave_id 字段返回.
 */
struct tee_token_args {
	unsigned long long enclave_id;
	unsigned long long token;
};

/* ENTER 与 RESUME 的参数. max_seconds 取 0 表示固件配置的上界; 大于该上界时
 * 调用以 EINVAL 失败, 不做截断. exit_code 为出参, 载荷自行退出时写入退出码;
 * ioctl 返回值只携带低 32 位的运行状态枚举. */
struct tee_run_args {
	unsigned long long enclave_id;
	unsigned long long token;
	unsigned long long max_seconds;
	unsigned long long exit_code;
};

/* 创建飞地: 载荷与执行参数在创建时给出, 进入时不再提供.
 * payload_size 为 0 表示载荷经 514 与 515 暂存. enclave_id 为出参. */
/* 创建标志: 屏蔽载荷经控制台写出的字节. */
#define TEE_CREATE_FLAG_QUIET_CONSOLE (1ULL << 0)

struct tee_create_args {
	unsigned long long token;
	unsigned long long payload_ptr;
	unsigned long long payload_size;
	unsigned long long argc;
	unsigned long long argv_ptr;
	unsigned long long flags;
	unsigned long long enclave_id;
};

/* 540: 建立批次. 清单由 attestation 私钥签名, 占一件数据类分区. */
struct tee_batch_create_args {
	unsigned long long count;
	unsigned long long manifest_ptr;
	unsigned long long manifest_len;
	unsigned long long flags;
	unsigned long long batch_id; /* 出参 */
};

/* 541: 交付一项. index 为出参. */
struct tee_batch_add_args {
	unsigned long long batch_id;
	unsigned long long payload_ptr;
	unsigned long long payload_size;
	unsigned long long argv_ptr;
	unsigned long long argc;
	unsigned long long index; /* 出参 */
};

/* 542、544 与 546 共用: 只带批次编号. */
struct tee_batch_id_args {
	unsigned long long batch_id;
};

/* 543: 查询一项. */
struct tee_batch_item_args {
	unsigned long long batch_id;
	unsigned long long index;
	unsigned long long enclave_id; /* 出参 */
	unsigned long long state;	   /* 出参 */
};

/* 545: 查询一项的结果. */
struct tee_batch_result_args {
	unsigned long long batch_id;
	unsigned long long index;
	unsigned long long state;	  /* 出参 */
	unsigned long long exit_code; /* 出参 */
};

/* 一项在批记录中的状态, 与固件的 BATCH_ITEM_* 一致. */
#define TEE_BATCH_ITEM_FREE		 0
#define TEE_BATCH_ITEM_CREATED	 1
#define TEE_BATCH_ITEM_DONE		 2
#define TEE_BATCH_ITEM_CANCELLED 3

/* 模块三个命令 (MODULE_REQ / MODULE_SIZE / MODULE_IMG) 共用的参数结构体.
 * enclave_id 与 token 为鉴权入参, 各命令的专属字段在匿名 union 中按命令取用.
 * 505 号调用交付的字节写入飞地 S 模式运行时经 509 号调用登记的接收缓冲区,
 * 其物理地址按该运行时自己的页表查询得到, 宿主不指定. */
struct tee_module_args {
	unsigned long long enclave_id;
	unsigned long long token;
	union {
		/* MODULE_REQ: 模块编号与请求类别均为出参. */
		struct {
			unsigned long long module_id;
			unsigned long long kind;
		} req;
		/* MODULE_SIZE: size 为入参, 取 0 表示宿主侧不存在该模块; status 为出参. */
		struct {
			unsigned long long size;
			unsigned long long status;
		} size;
		/* MODULE_IMG: buf_ptr 与 size 为入参, 其余为出参.
		 * 505 号调用还以 a2 回传实际写入的字节数, 而内核的 sbi_ecall 只取回
		 * a0 与 a1, 故该值不回传用户态; 成功时它等于入参 size, 飞地侧另经
		 * 508 号调用读取它. */
		struct {
			unsigned long long buf_ptr;
			unsigned long long size;
			unsigned long long status;
			unsigned long long pa;
		} image;
	};
};

#endif /* TEE_ENCLAVE_ABI_H */
