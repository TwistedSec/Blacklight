import hashlib
import winreg


class MachineIdentityError(RuntimeError):
    """Raised when Blacklight cannot establish machine identity."""


_MACHINE_GUID_KEY = r"SOFTWARE\Microsoft\Cryptography"
_MACHINE_GUID_VALUE = "MachineGuid"
_MACHINE_ID_NAMESPACE = "blacklight-machine-v1"


def machine_id_from_guid(machine_guid: str) -> str:
    if not isinstance(machine_guid, str):
        raise ValueError(
            "Machine GUID must be a string."
        )

    normalized = (
        machine_guid
        .strip()
        .strip("{}")
        .lower()
    )

    if not normalized:
        raise ValueError(
            "Machine GUID cannot be empty."
        )

    material = (
        f"{_MACHINE_ID_NAMESPACE}:{normalized}"
    ).encode("utf-8")

    digest = hashlib.sha256(material).hexdigest()

    return f"bl-{digest}"


def get_machine_id() -> str:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _MACHINE_GUID_KEY,
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            machine_guid, _ = winreg.QueryValueEx(
                key,
                _MACHINE_GUID_VALUE,
            )
    except OSError as exc:
        raise MachineIdentityError(
            "Unable to read the Windows machine identity."
        ) from exc

    try:
        return machine_id_from_guid(machine_guid)
    except (TypeError, ValueError) as exc:
        raise MachineIdentityError(
            "Windows returned an invalid machine identity."
        ) from exc
