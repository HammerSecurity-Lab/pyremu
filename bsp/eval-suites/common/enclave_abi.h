/* enclave_abi.h - Linux 飞地设备的用户态接口.
 *
 * /dev/tee_enclave: 以 ioctl 管理飞地生命周期.
 * ioctl 经 SBI ecall 转入 OpenSBI 的 M 模式飞地扩展, 扩展标识 0x20221222.
 *
 * 本文件定义设备路径、SBI 功能号、ioctl 命令码、参数结构体与运行状态枚举,
 * 是驱动、评测工具与 M 模式固件之间共享的接口约定.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef ENCLAVE_ABI_H
#define ENCLAVE_ABI_H

#include <stdint.h>
#include <sys/ioctl.h>

#define TEE_DEVICE_PATH "/dev/tee_enclave"
#define TEE_IOC_MAGIC	'T'

/* 飞地扩展调用号, 按固件 enclave_ext/enclave_api 的分组排列. */

/* basic/ */
#define SBI_ENCLAVE_EXT_CREATE			  400
#define SBI_ENCLAVE_EXT_ENTER			  401
#define SBI_ENCLAVE_EXT_SHUTDOWN		  403
#define SBI_ENCLAVE_EXT_SUSPEND			  404
#define SBI_ENCLAVE_EXT_RESUME			  405
#define SBI_ENCLAVE_EXT_GET_ENCLAVE_ID	  407
#define SBI_ENCLAVE_EXT_GET_HARTID		  408
#define SBI_ENCLAVE_EXT_GET_AVAILABLE_MEM 409

/* host_req/ */
#define SBI_ENCLAVE_EXT_REQUEST_SHUTDOWN 410

/* mem/ */
#define SBI_ENCLAVE_EXT_MEM_ALLOC 500

/* ext_mod/ */
#define SBI_ENCLAVE_EXT_MODULE_REQ	  503
#define SBI_ENCLAVE_EXT_MODULE_SIZE	  504
#define SBI_ENCLAVE_EXT_MODULE_IMG	  505
#define SBI_ENCLAVE_EXT_MODULE_RESULT 508

/* 容量查询与共享代码段. 511 返回空闲槽位与槽位总数; 512 返回共享代码段的物理
 * 基址与字节数, 该段建立之前两者为 0. */
#define SBI_ENCLAVE_EXT_GET_CAPACITY	511
#define SBI_ENCLAVE_EXT_GET_SHARED_CODE 512

/* 多载荷应用 as_one/: 514 建立批次与签名清单, 515 交付一项, 516 进入飞地,
 * 517 查询一项; 518 与 519 由飞地内的 S 模式取清单与交回校验结论, 宿主不直接
 * 使用. */
#define SBI_ENCLAVE_EXT_AS_ONE_BEGIN	514
#define SBI_ENCLAVE_EXT_AS_ONE_ADD		515
#define SBI_ENCLAVE_EXT_AS_ONE_ENTER	516
#define SBI_ENCLAVE_EXT_AS_ONE_QUERY	517
#define SBI_ENCLAVE_EXT_AS_ONE_MANIFEST 518
#define SBI_ENCLAVE_EXT_AS_ONE_VERDICT	519
#define SBI_ENCLAVE_EXT_AS_ONE_ITEM		520

/* 批量可信应用 batch/: 一次提交为每个载荷创建一个独立飞地.
 * 540 建立批次与清单, 541 交付一项并创建成员, 542 提交, 543 查询一项,
 * 544 等待整批完成, 545 查询一项的结果, 546 释放批记录, 547 无目标调度. */
#define SBI_ENCLAVE_EXT_BATCH_BEGIN	  540
#define SBI_ENCLAVE_EXT_BATCH_ADD	  541
#define SBI_ENCLAVE_EXT_BATCH_COMMIT  542
#define SBI_ENCLAVE_EXT_BATCH_ITEM	  543
#define SBI_ENCLAVE_EXT_BATCH_WAIT	  544
#define SBI_ENCLAVE_EXT_BATCH_RESULT  545
#define SBI_ENCLAVE_EXT_BATCH_RELEASE 546
#define SBI_ENCLAVE_EXT_ENCLAVE_RUN	  547

/* basic/ */
/* 创建飞地: 载荷与执行参数在此时提交, 飞地执行到启动挂起点后返回.
 * 入参为 struct tee_create_args, enclave_id 为出参. */
#define TEE_IOC_CREATE _IOWR(TEE_IOC_MAGIC, 0, struct tee_create_args)

/* 进入既有飞地: 飞地编号、令牌与本次最长执行秒数.
 * 仅在目标把控制交还宿主时返回, 或在调用期出错时返回. 交还原因见
 * enum tee_run_state; 退出码写入入参结构的 exit_code 字段. */
#define TEE_IOC_ENTER _IOWR(TEE_IOC_MAGIC, 1, struct tee_run_args)

/* 查询当前 mdid, 取值 0 表示宿主. */
#define TEE_IOC_GET_ENCLAVE_ID _IOR(TEE_IOC_MAGIC, 2, uint64_t)

/* 查询可用内存池, 单位为 2 MiB 分区. */
#define TEE_IOC_GET_AVAILABLE_MEM _IOR(TEE_IOC_MAGIC, 3, struct tee_mem_info)

/* 挂起指定飞地: 入参为 struct tee_token_args.
 * 由宿主发起, 飞地正在另一个 hart 上运行时经 IPI 在安全点切换. */
#define TEE_IOC_SUSPEND _IOW(TEE_IOC_MAGIC, 4, struct tee_token_args)

/* 按编号恢复已挂起的飞地.
 * 返回规则与 TEE_IOC_ENTER 相同. 入参为 struct tee_run_args,
 * 退出码写入其 exit_code 字段. */
#define TEE_IOC_RESUME _IOWR(TEE_IOC_MAGIC, 5, struct tee_run_args)

/* 终止当前飞地: 清除内存, 释放槽位并执行 mfence.did.
 * 入参为 struct tee_token_args.
 *
 * 目标飞地正运行在其它 hart 上时不做同步终止: M 模式代为置位终止请求并向该
 * hart 发定向 IPI, 随后本调用在 M 模式内等待到该编号的飞地不再存在, 故返回时
 * 该飞地已不存在. 终止结果由该 hart 上阻塞中的 ENTER 或 RESUME 回传. 只请求
 * 终止而不等待其结果时用 TEE_IOC_REQUEST_SHUTDOWN. */
#define TEE_IOC_SHUTDOWN _IOW(TEE_IOC_MAGIC, 6, struct tee_token_args)

/* host_req/ */
/* 请求持有该飞地的 hart 自行终止它.
 * 与 TEE_IOC_SHUTDOWN 的分工: 本命令只表示请求已受理并经 IPI 送达, 不返回终止
 * 结果; 令牌在 M 模式锁内校验通过后才置位. 飞地经 SBI 411 读到该请求后走自退出
 * 路径. */
#define TEE_IOC_REQUEST_SHUTDOWN _IOWR(TEE_IOC_MAGIC, 7, struct tee_token_args)

/* ext_mod/ */
/* 模块三个命令共用 struct tee_module_args, 各自的专属字段在该结构的匿名 union
 * 中按命令取用. 505 的映像缓冲区经内核缓冲区中转, 因为 M 模式只读取 U=0 的页. */
#define TEE_IOC_MODULE_REQ	_IOWR(TEE_IOC_MAGIC, 9, struct tee_module_args)
#define TEE_IOC_MODULE_SIZE _IOWR(TEE_IOC_MAGIC, 10, struct tee_module_args)
#define TEE_IOC_MODULE_IMG	_IOWR(TEE_IOC_MAGIC, 11, struct tee_module_args)

/* capacity queries */
/* 511: 空闲槽位与槽位总数. 空闲分区与最长连续空闲分区另由
 * TEE_IOC_GET_AVAILABLE_MEM 给出. */
#define TEE_IOC_GET_CAPACITY _IOR(TEE_IOC_MAGIC, 12, struct tee_capacity)

/* 512: 共享代码段的物理基址与字节数. */
#define TEE_IOC_GET_SHARED_CODE _IOR(TEE_IOC_MAGIC, 13, struct tee_shared_code)

/* as_one/ */
/* 514: 建立多载荷批次. 清单是经 attestation 私钥签名的字节块, 占一件数据类
 * 分区; 其余命令 (515 至 517) 的项索引与状态见各自的参数结构体. */
#define TEE_IOC_AS_ONE_BEGIN _IOW(TEE_IOC_MAGIC, 14, struct tee_as_one_begin_args)

/* 515: 交付一项. index 为出参, 取值为该项在批次中的索引. */
#define TEE_IOC_AS_ONE_ADD _IOWR(TEE_IOC_MAGIC, 15, struct tee_as_one_add_args)

/* 516: 进入交付完毕的批次. 使用 struct tee_as_one_enter_args,
 * 退出码写入 exit_code 字段. */
#define TEE_IOC_AS_ONE_ENTER _IOWR(TEE_IOC_MAGIC, 17, struct tee_as_one_enter_args)

/* 517: 查询一项. state 取 0 表示空槽、1 表示已暂存、2 表示已通过校验. */
#define TEE_IOC_AS_ONE_QUERY _IOWR(TEE_IOC_MAGIC, 16, struct tee_as_one_query_args)

/* batch/ */
/* 547: 进入无目标调度循环, 选取并运行任意就绪飞地, 无就绪飞地时返回. */
#define TEE_IOC_ENCLAVE_RUN _IO(TEE_IOC_MAGIC, 18)

/* 批量可信应用: 540 至 546 的宿主接口. */
#define TEE_IOC_BATCH_BEGIN	  _IOWR(TEE_IOC_MAGIC, 19, struct tee_batch_create_args)
#define TEE_IOC_BATCH_ADD	  _IOWR(TEE_IOC_MAGIC, 20, struct tee_batch_add_args)
#define TEE_IOC_BATCH_COMMIT  _IOWR(TEE_IOC_MAGIC, 21, struct tee_batch_id_args)
#define TEE_IOC_BATCH_ITEM	  _IOWR(TEE_IOC_MAGIC, 22, struct tee_batch_item_args)
#define TEE_IOC_BATCH_WAIT	  _IOW(TEE_IOC_MAGIC, 23, struct tee_batch_id_args)
#define TEE_IOC_BATCH_RESULT  _IOWR(TEE_IOC_MAGIC, 24, struct tee_batch_result_args)
#define TEE_IOC_BATCH_RELEASE _IOW(TEE_IOC_MAGIC, 25, struct tee_batch_id_args)

/* 模块请求的类别, 与 M 模式的 ENCLAVE_MODULE_KIND_* 一致. 宿主按类别决定
 * 报告映像字节数还是交付映像. */
#define TEE_MODULE_KIND_NONE 0
#define TEE_MODULE_KIND_SIZE 1
#define TEE_MODULE_KIND_LOAD 2

/* 交付结果, 与 M 模式的 ENCLAVE_MODULE_STATUS_* 一致. */
#define TEE_MODULE_STATUS_NONE	 0 /* 尚无结果 */
#define TEE_MODULE_STATUS_OK	 1 /* 映像已写入接收缓冲区 */
#define TEE_MODULE_STATUS_NOENT	 2 /* 模块不存在, 宿主报告的字节数为 0 */
#define TEE_MODULE_STATUS_WRFAIL 3 /* 交付的字节数与报告的不符, 或写入失败 */

/* 模块编号取该值表示无挂起请求. */
#define TEE_MODULE_ID_NONE 0xFFFFFFFFULL

/* ---- ENTER、RESUME 与 AS_ONE_ENTER 的运行状态与退出码 ----
 *
 * M 模式把控制交还宿主时, 把运行状态枚举与退出码打包在 sbiret.value:
 * 低 32 位为 enum tee_run_state, 高 32 位为退出码. 驱动把低 32 位作为 ioctl
 * 返回值, 把高 32 位写入入参结构的 exit_code 字段, 避免内核截断 ioctl 返回值:
 *
 *   rc >= 0: 控制已交还宿主, rc 即枚举值; 退出码从结构体 exit_code 读取;
 *   rc < 0: 调用期失败, 取值为 errno, 载荷未被转入运行, 无状态可读.
 *
 * 该枚举描述飞地此刻处于哪种情形, 由发起方与退出码两部分构成, 不是成功或失败
 * 的结论; 调用方据此决定继续 RESUME、判成功或判失败.
 *
 * 调用期失败的错误码中有两个为本扩展专有, 须与本飞地的运行状态区分开:
 *   EBUSY  该 TA 已有未取回的模块请求. M 模式回 SBI_ERR_ENCLAVE_QUEUE_FULL,
 *          驱动折算为 EBUSY. 本次请求未被受理, 已排队的请求不受影响, 稍后重试
 *          可被受理;
 *   ENOENT 等待期间该编号的飞地已被终止. M 模式回 SBI_ERR_ENCLAVE_GONE, 驱动
 *          折算为 ENOENT. 重试同一编号不会成功.
 * 资源暂不可得本身不构成失败: 请求方 hart 在 M 模式内按到达顺序等待, 条件成立
 * 才继续把这次请求做完, 故返回之时结果已在手中, 调用方不需要重试循环.
 */
enum tee_run_state {
	TEE_RUN_SUSPENDED  = 0, /* 时间片配额让出: 载荷存活挂起, 应 RESUME 继续 */
	TEE_RUN_EXITED	   = 1, /* 载荷经 SHUTDOWN 自行结束, 退出码为 0 */
	TEE_RUN_EXITED_ERR = 2, /* 载荷经 SHUTDOWN 自行结束, 退出码非 0 */
	TEE_RUN_ABORTED	   = 3, /* 仅在终止类别落在枚举之外时写入, 当前不可达 */
	TEE_RUN_HOST_KILL  = 4, /* 宿主请求终止, 载荷未运行到退出 */
	TEE_RUN_TIMEOUT	   = 5, /* 本次调用给出的最长执行时间到, 飞地已被终止 */
};

/* ---- 运行状态取值 ----
 *
 * 驱动把运行状态枚举作为 ioctl 返回值; 退出码经入参结构体的 exit_code 字段
 * 返回, 仅 EXITED_ERR 时非零. 调用期失败 rc < 0 时无运行状态可读.
 */
#define TEE_RUN_STATE(rc) ((int)(rc))

struct tee_mem_info {
	uint64_t free_total;	 /* 空闲的 2 MiB 分区数 */
	uint64_t max_contiguous; /* 最大连续空闲分区数 */
};

/* 511 号调用的结果. 内核的 sbi_ecall 只取回 a0 与 a1, 故本结构只含这两项. */
struct tee_capacity {
	uint64_t free_slots;  /* 空闲的飞地槽位数 */
	uint64_t total_slots; /* 飞地槽位总数 */
};

/* 512 号调用的结果: 共享代码段的物理基址与字节数. */
struct tee_shared_code {
	uint64_t pa;
	uint64_t len;
};

/* 514: 建立批次. 清单是经 attestation 私钥签名的字节块, 其布局为
 *   magic "TABM" | count (u32 小端) |
 *   count × { len (u64 小端), SHA-256 } | 64 字节 ECDSA 签名.
 * 每项的长度与摘要是对应载荷的字节数与 SHA-256; 签名覆盖其前的全部字节. */
struct tee_as_one_begin_args {
	uint64_t enclave_id;
	uint64_t token;
	uint64_t count;		   /* 项数, 至多 8 */
	uint64_t manifest_ptr; /* 清单在宿主进程中的地址 */
	uint64_t manifest_len; /* 清单字节数, 至多一件 2 MiB 分区 */
};

/* 515: 交付一项. argv 的序列化方式与 ENTER 相同; 索引为出参. */
struct tee_as_one_add_args {
	uint64_t enclave_id;
	uint64_t token;
	uint64_t payload_ptr;
	uint64_t payload_size;
	uint64_t argv_ptr;
	uint64_t argc;
	uint64_t index; /* 出参: 该项在批次中的索引 */
};

/* 517: 查询一项. */
struct tee_as_one_query_args {
	uint64_t enclave_id;
	uint64_t index;
	uint64_t state; /* 出参: 0 空槽, 1 已暂存, 2 已通过校验 */
	uint64_t pa;	/* 出参: 载荷的物理基址 */
};

/* 批量装载中一项的状态, 与固件的 AS_ONE_ITEM_* 一致. */
#define TEE_AS_ONE_ITEM_FREE   0
#define TEE_AS_ONE_ITEM_STAGED 1
#define TEE_AS_ONE_ITEM_PASSED 2

/* 以管理令牌鉴权的宿主侧命令参数.
 *
 * 飞地编号与创建时登记的管理令牌这一对字段由 ENTER、SUSPEND、RESUME、SHUTDOWN
 * 与 REQUEST_SHUTDOWN 共用, 两者均为入参. */
struct tee_token_args {
	uint64_t enclave_id; /* 目标飞地编号 */
	uint64_t token;		 /* 创建时登记的管理令牌 */
};

/* ENTER 与 RESUME 的参数. max_seconds 为本次最长执行秒数: 0 表示取固件配置的
 * 上界, 大于该上界时调用以 EINVAL 失败, 不做截断. exit_code 为出参, 载荷自行
 * 退出时写入退出码; ioctl 返回值携带运行状态枚举. */
struct tee_run_args {
	uint64_t enclave_id;
	uint64_t token;
	uint64_t max_seconds;
	uint64_t exit_code; /* 出参 */
};

/* 516 的参数: 进入交付完毕的批次. exit_code 为出参, 载荷自行退出时写入退出码;
 * ioctl 返回值携带运行状态枚举. */
struct tee_as_one_enter_args {
	uint64_t enclave_id;
	uint64_t token;
	uint64_t exit_code; /* 出参 */
};

/* 创建飞地: 载荷与执行参数在创建时给出, 进入时不再提供.
 * payload_size 为 0 表示载荷经 514 与 515 暂存. enclave_id 为出参. */
/* 创建标志: 屏蔽载荷经控制台写出的字节. */
#define TEE_CREATE_FLAG_QUIET_CONSOLE (1ULL << 0)

struct tee_create_args {
	uint64_t token;
	uint64_t payload_ptr;
	uint64_t payload_size;
	uint64_t argc;
	uint64_t argv_ptr;
	uint64_t flags;
	uint64_t enclave_id;
};

/* 540: 建立批次. 清单由 attestation 私钥签名, 占一件数据类分区; 项数至多 256. */
struct tee_batch_create_args {
	uint64_t count;
	uint64_t manifest_ptr;
	uint64_t manifest_len;
	uint64_t flags;	   /* 见 TEE_CREATE_FLAG_* */
	uint64_t batch_id; /* 出参 */
};

/* 541: 交付一项. index 为出参, 取值为该项在批次中的索引. */
struct tee_batch_add_args {
	uint64_t batch_id;
	uint64_t payload_ptr;
	uint64_t payload_size;
	uint64_t argv_ptr;
	uint64_t argc;
	uint64_t index; /* 出参 */
};

/* 542、544 与 546 共用: 只带批次编号. */
struct tee_batch_id_args {
	uint64_t batch_id;
};

/* 543: 查询一项. state 取 TEE_BATCH_ITEM_*. */
struct tee_batch_item_args {
	uint64_t batch_id;
	uint64_t index;
	uint64_t enclave_id; /* 出参 */
	uint64_t state;		 /* 出参 */
};

/* 545: 查询一项的结果. */
struct tee_batch_result_args {
	uint64_t batch_id;
	uint64_t index;
	uint64_t state;		/* 出参 */
	uint64_t exit_code; /* 出参 */
};

/* 一项在批记录中的状态, 与固件的 BATCH_ITEM_* 一致. */
#define TEE_BATCH_ITEM_FREE		 0
#define TEE_BATCH_ITEM_CREATED	 1
#define TEE_BATCH_ITEM_DONE		 2
#define TEE_BATCH_ITEM_CANCELLED 3

/* 模块三个命令 MODULE_REQ、MODULE_SIZE、MODULE_IMG 共用的参数结构体.
 * enclave_id 与 token 为三者共有的入参: token 是创建该飞地时登记的管理令牌,
 * M 模式在锁内比对后才应答. 各命令的专属字段在匿名 union 中按命令取用.
 * 505 号调用交付的字节写入该飞地 S 模式运行时经 509 号调用登记的接收缓冲区,
 * 其物理地址按该运行时自己的页表查询得到, 宿主不指定. */
struct tee_module_args {
	uint64_t enclave_id;
	uint64_t token;
	union {
		/* MODULE_REQ: 模块编号与请求类别均为出参. */
		struct {
			uint64_t module_id;
			uint64_t kind;
		} req;
		/* MODULE_SIZE: size 为入参, 取 0 表示宿主侧不存在该模块; status 为
		 * 出参. */
		struct {
			uint64_t size;
			uint64_t status;
		} size;
		/* MODULE_IMG: buf_ptr 与 size 为入参, 指向用户缓冲区; status 与 pa 为
		 * 出参. 505 号调用还以 a2 回传实际写入的字节数, 而内核的 sbi_ecall
		 * 只取回 a0 与 a1, 故该值不回传用户态; 成功时它等于入参 size, 飞地侧
		 * 另经 508 号调用读取它. */
		struct {
			uint64_t buf_ptr;
			uint64_t size;
			uint64_t status;
			uint64_t pa;
		} image;
	};
};

#endif /* ENCLAVE_ABI_H */
