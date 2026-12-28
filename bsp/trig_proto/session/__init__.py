# SPDX-LICENSE-IDENTIFIER: MIT
"""协议栈传输测试的运行期: Broker、两个端点与结果汇总.

默认传输方式为共享内存: 先在父进程建立四组共享队列, 再用 spawn 启动两个
端点进程, 最后由父进程启动 Broker 线程. 端点按 ``--transport socket`` 运行时
改为各自的子进程经 Unix 套接字连接 Broker.
"""

from __future__ import annotations

from bsp.trig_proto.session.broker import FRAME_PARSERS, SEMANTIC_MODELS
from bsp.trig_proto.session.run import RunSession

__all__ = [
    "FRAME_PARSERS",
    "SEMANTIC_MODELS",
    "RunSession",
]
