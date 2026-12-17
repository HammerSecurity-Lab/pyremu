"""网络组件测试: 端点部署、Linux 启动器与客户机载荷."""

from __future__ import annotations

# isort: off
import pyremu.emulator
# isort: on

from bsp.trig_proto.config import (
    configure_endpoint_peripherals,
    default_endpoints,
    endpoint_platform,
    EndpointConfig,
    OUTPUT_DIR,
)
from bsp.trig_proto.deploy import (
    build_launch_command,
    Deployment,
    deployment_matrix,
)
from bsp.trig_proto.errors import UnsupportedDeploymentError
from bsp.trig_proto.links import (
    attach_hci_serial,
    attach_radio,
    HciSerialLink,
)
from bsp.trig_proto.types import EndpointImage

_EMULATOR_MODULE = pyremu.emulator

__all__ = [
    "Deployment",
    "EndpointConfig",
    "EndpointImage",
    "HciSerialLink",
    "OUTPUT_DIR",
    "UnsupportedDeploymentError",
    "attach_hci_serial",
    "attach_radio",
    "build_launch_command",
    "configure_endpoint_peripherals",
    "default_endpoints",
    "deployment_matrix",
    "endpoint_platform",
]
