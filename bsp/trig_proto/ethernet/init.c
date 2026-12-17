/* 端点 init — 配置单张 virtio-net, 按所选协议层收发固定模式的数据.
 *
 * 运行在标准 S 模式 Linux 下的用户态, 不涉及飞地或 M 模式路径.
 * 不依赖 iproute2、netns 或 Debian rootfs; 通过 ioctl 配置 eth0,
 * 由内核自动挂载的 devtmpfs 提供 /dev/console.
 *
 * 编译宏:
 *   ROLE_TX / ROLE_RX  端点角色
 *   LAYER_NAME         被测协议层名
 *   LAYER_*            被测协议层编译开关: eth、ipv4、ipv6、tcp、udp
 *   IP_ADDR            本端 IPv4 地址, 如 "10.0.0.1"
 *   PEER_ADDR          对端 IPv4 地址
 *   PEER_MAC           对端 MAC 地址
 *   PORT               监听与连接端口
 *   TOTAL_BYTES        发送或接收的字节数
 *   CHUNK_SIZE         每次读写字节数
 */

#include "common.h"

#ifdef ROLE_TX
#define ENDPOINT_ROLE "tx"
#else
#define ENDPOINT_ROLE "rx"
#endif

int main(void) {
	int rc;

	setvbuf(stdout, NULL, _IONBF, 0);
	rc = protocol_run();
	if (rc == 0) {
		printf(
			"DONE layer=%s role=%s rc=0\n",
			LAYER_NAME,
			ENDPOINT_ROLE
		);
	} else {
		const char *reason = failure_reason();

		printf(
			"FAIL layer=%s role=%s rc=%d reason=%s\n",
			LAYER_NAME,
			ENDPOINT_ROLE,
			rc,
			reason[0] != '\0' ? reason : "unknown"
		);
	}
	result_sync();
	sync();
	reboot(LINUX_REBOOT_CMD_POWER_OFF);
	for (;;) {
		pause();
	}
	return rc;
}
