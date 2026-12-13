from __future__ import annotations

from dataclasses import dataclass
from getpass import getpass

import boto3

from core.aws_client import create_read_client
from core.runtime import ScanContext, ScanIssue, issue_from_exception, new_id, utc_now


DEFAULT_REGION = "ap-southeast-1"


def _ask_manual_field(
    prompt: str,
    label: str,
    *,
    hidden: bool = False,
    required: bool = True,
    expected_length: int | None = None,
) -> str:
    """Confirm input without echoing secrets or accepting broken paste data."""
    while True:
        value = (getpass(prompt) if hidden else input(prompt)).strip()
        if not value:
            if required:
                print(f"[!] {label} đang rỗng. Dán giá trị rồi nhấn Enter để thử lại.")
                continue
            print(f"[+] Không sử dụng {label}.")
            return ""
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
            print(f"[!] {label} có khoảng trắng hoặc ký tự điều khiển. Vui lòng dán lại riêng giá trị.")
            continue
        if any(char in value for char in ('\"', "'")):
            print(f"[!] {label} chứa dấu ngoặc kép/đơn. Chỉ dán giá trị, không kèm dấu ngoặc.")
            continue
        if expected_length is not None and len(value) != expected_length:
            print(f"[!] Đã nhận {len(value)} ký tự cho {label}; cần {expected_length}. Vui lòng dán lại.")
            continue
        print(f"[+] Đã nhận {label}: {len(value)} ký tự.")
        return value


@dataclass(frozen=True)
class SessionConfig:
    region: str = DEFAULT_REGION
    credential_mode: str = "default"
    profile_name: str | None = None
    access_key: str | None = None
    secret_key: str | None = None
    session_token: str | None = None

    @property
    def credential_source(self) -> str:
        if self.credential_mode == "profile":
            return f"shared-profile:{self.profile_name}"
        if self.credential_mode == "manual":
            return "manual-input"
        return "boto3-default-chain"


def ask_session_config() -> SessionConfig:
    """Collect connection settings without displaying secret values."""
    print("=== AWS Session Configuration ===")
    region = input(f"AWS Region (default: {DEFAULT_REGION}): ").strip() or DEFAULT_REGION
    print("Credential mode: [1] Default chain  [2] AWS profile  [3] Manual")

    while True:
        selection = input("Choose mode (default: 1): ").strip() or "1"
        if selection in {"1", "2", "3"}:
            break
        print("[!] Please choose 1, 2, or 3.")

    if selection == "2":
        while True:
            profile_name = input("AWS profile name: ").strip()
            if profile_name:
                return SessionConfig(
                    region=region,
                    credential_mode="profile",
                    profile_name=profile_name,
                )
            print("[!] Profile name cannot be empty.")

    if selection == "3":
        print("Dán từng giá trị rồi nhấn Enter. Secret Key và Token được ẩn; số ký tự sẽ được xác nhận.")
        access_key = _ask_manual_field("AWS Access Key ID: ", "Access Key ID")
        secret_key = _ask_manual_field(
            "AWS Secret Access Key: ", "Secret Access Key", hidden=True, expected_length=40
        )
        temporary_key = access_key.startswith("ASIA")
        token_requirement = "required for temporary key" if temporary_key else "optional"
        session_token = _ask_manual_field(
            f"AWS Session Token ({token_requirement}): ",
            "Session Token",
            hidden=True,
            required=temporary_key,
        ) or None
        return SessionConfig(
            region=region,
            credential_mode="manual",
            access_key=access_key,
            secret_key=secret_key,
            session_token=session_token,
        )

    return SessionConfig(region=region)


def create_boto3_session(config: SessionConfig):
    """Create the single boto3 Session shared by every plugin in a scan."""
    if config.credential_mode == "profile":
        return boto3.Session(profile_name=config.profile_name, region_name=config.region)
    if config.credential_mode == "manual":
        if not config.access_key or not config.secret_key:
            raise ValueError("Access key and secret key are required in manual mode")
        return boto3.Session(
            aws_access_key_id=config.access_key,
            aws_secret_access_key=config.secret_key,
            aws_session_token=config.session_token,
            region_name=config.region,
        )
    if config.credential_mode != "default":
        raise ValueError(f"Unsupported credential mode: {config.credential_mode}")
    return boto3.Session(region_name=config.region)


def create_scan_context(
    session,
    config: SessionConfig,
    *,
    resolve_identity: bool = True,
) -> tuple[ScanContext, list[ScanIssue]]:
    """Resolve account identity once; failures become visible startup issues."""
    context = ScanContext(
        session_id=new_id("session"),
        started_at=utc_now(),
        regions=[config.region],
        credential_source=config.credential_source,
    )
    if not resolve_identity:
        context.mode = "offline"
        return context, []

    try:
        identity = create_read_client(session, "sts").get_caller_identity()
        context.account_id = identity.get("Account")
        context.principal_arn = identity.get("Arn")
        context.principal_user_id = identity.get("UserId")
        return context, []
    except Exception as exc:
        issue = issue_from_exception(
            exc,
            stage="session_initialization",
            service="STS",
            operation="GetCallerIdentity",
        )
        return context, [issue]
