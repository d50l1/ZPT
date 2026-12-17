from plugins.system_enum_parts.core import EnumCoreMixin
from plugins.system_enum_parts.rendering import EnumRenderMixin
from plugins.system_enum_parts.windows import WindowsAuditMixin
from plugins.system_enum_parts.linux import LinuxAuditMixin
from plugins.system_enum_parts.shared import MODULE_VERSION

class Plugin(EnumCoreMixin, EnumRenderMixin, WindowsAuditMixin, LinuxAuditMixin):
    """Adaptive read-only Windows/Linux audit."""

    name = "enum"
    description = "Adaptive Windows/Linux audit with automatic full/limited mode"
    DEFAULT_TIMEOUT = 90
    DEFAULT_LIMIT = 50
