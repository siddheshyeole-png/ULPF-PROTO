"""Path traversal prevention and filename sanitization utilities."""

import os
from pathlib import Path
import re


class PathTraversalError(ValueError):
    """Raised when an untrusted file path attempts to escape the root directory."""
    pass


# Unsafe filename characters across Windows and POSIX
_ILLEGAL_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def sanitize_filename(filename: str, default_name: str = "event_export") -> str:
    """Sanitize arbitrary user-supplied filename to prevent directory traversal and injection.

    Args:
        filename: Raw user-supplied filename string.
        default_name: Fallback filename if input is entirely empty or invalid.

    Returns:
        Safe filename string without slashes or illegal characters.
    """
    if not filename:
        return default_name

    # Strip NUL bytes and whitespace
    clean = filename.replace("\x00", "").strip()

    # Extract only base filename, stripping leading paths
    clean = os.path.basename(clean)

    # Remove illegal characters
    clean = _ILLEGAL_FILENAME_CHARS.sub("_", clean)

    # Prevent '.' or '..' filenames
    if clean in ("", ".", ".."):
        clean = default_name

    # Limit filename length to 255 characters
    return clean[:255]


def safe_resolve_path(
    target_path: str | Path,
    base_dir: str | Path | None = None,
    must_exist: bool = False,
) -> Path:
    """Safely resolve path and ensure it stays within the intended base directory.

    Args:
        target_path: Path string or Path object to resolve.
        base_dir: Optional sandbox root directory. If provided, target_path must be within base_dir.
        must_exist: If True, target_path must exist on the filesystem.

    Returns:
        Resolved absolute Path.

    Raises:
        PathTraversalError: If target_path contains NUL bytes, escapes base_dir, or is invalid.
    """
    raw_str = str(target_path)
    if "\x00" in raw_str:
        raise PathTraversalError("Path contains prohibited NUL bytes")

    path_obj = Path(target_path).expanduser()

    try:
        resolved_target = path_obj.resolve()
    except Exception as exc:
        raise PathTraversalError(f"Failed to resolve path: {exc}") from exc

    if base_dir is not None:
        base_obj = Path(base_dir).expanduser().resolve()
        try:
            resolved_target.relative_to(base_obj)
        except ValueError:
            raise PathTraversalError(
                f"Path traversal detected: '{target_path}' escapes base directory '{base_dir}'"
            )

    if must_exist and not resolved_target.exists():
        raise FileNotFoundError(f"File not found: '{resolved_target}'")

    return resolved_target
