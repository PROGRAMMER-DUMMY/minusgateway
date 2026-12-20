"""Static web console asset allowlists, CSP headers, and safe file serving."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from fastapi import HTTPException, Response

WEB_DIR = Path(__file__).resolve().parent / "web"
WEB_FONTS_DIR = WEB_DIR / "fonts"
WEB_UI_ROUTES: tuple[str, ...] = ("/", "/catalog", "/playground", "/tokens", "/events")
WEB_ASSETS: dict[str, str] = {
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}
WEB_FONTS: dict[str, str] = {
    "inter-latin.woff2": "font/woff2",
    "inter-latin-ext.woff2": "font/woff2",
    "sono-latin.woff2": "font/woff2",
    "sono-latin-ext.woff2": "font/woff2",
}
WEB_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)
WEB_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": WEB_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

__all__ = [
    "WEB_ASSETS",
    "WEB_CSP",
    "WEB_DIR",
    "WEB_FONTS",
    "WEB_FONTS_DIR",
    "WEB_SECURITY_HEADERS",
    "WEB_UI_ROUTES",
    "read_safe_static_file",
    "read_web_asset",
    "read_web_font",
    "serve_web_static",
]


def read_safe_static_file(base_dir: Path, filename: str) -> bytes | None:
    """Read a regular non-symlink file directly under base_dir, or return None."""
    candidate = base_dir / filename
    if candidate.is_symlink() or not candidate.is_file():
        return None
    resolved = candidate.resolve()
    if resolved.parent != base_dir.resolve():
        return None
    return resolved.read_bytes()


def read_web_asset(filename: str) -> bytes | None:
    """Read a top-level web UI asset from WEB_DIR."""
    return read_safe_static_file(WEB_DIR, filename)


def read_web_font(filename: str) -> bytes | None:
    """Read a self-hosted font file from WEB_FONTS_DIR."""
    return read_safe_static_file(WEB_FONTS_DIR, filename)


def serve_web_static(
    filename: str,
    allowlist: dict[str, str],
    reader: Callable[[str], bytes | None],
) -> Response:
    """Serve an allowlisted static asset with security headers, or raise 404."""
    media_type = allowlist.get(filename)
    if media_type is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": {
                    "message": "Asset not found.",
                    "type": "not_found_error",
                    "code": "web_asset_missing",
                }
            },
        )
    content = reader(filename)
    if content is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": {
                    "message": "Asset file missing on disk.",
                    "type": "not_found_error",
                    "code": "web_asset_missing",
                }
            },
        )
    return Response(content=content, media_type=media_type, headers=WEB_SECURITY_HEADERS)
