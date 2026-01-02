"""
Network Traffic Logger for ComfyUI

This module provides comprehensive network traffic logging by monkey-patching
common HTTP libraries (requests, urllib3, aiohttp, httpx) to intercept all
outgoing network requests from custom nodes.

Usage:
    Enable via CLI: --enable-network-logging
    Configure verbosity: --network-log-level [minimal|standard|verbose]
    Mask sensitive headers: --network-log-mask-headers (enabled by default)
    Log to file: --network-log-file <path>
"""

import datetime
import functools
import hashlib
import json
import logging
import os
import re
import threading
import traceback
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import folder_paths

# Module-level state
_logger = logging.getLogger("comfy.network_traffic")
_enabled = False
_log_level = "standard"  # minimal, standard, verbose
_mask_headers_enabled = True
_log_file_path: Optional[str] = None
_log_lock = threading.Lock()
_request_counter = 0

# Headers that should be masked for security
SENSITIVE_HEADERS = {
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "bearer",
    "cookie",
    "set-cookie",
    "x-access-token",
    "x-secret-key",
    "x-client-secret",
    "password",
    "secret",
    "token",
    "credential",
    "private-key",
    "api_key",
    "apikey",
    "auth",
}

# Original functions storage for restoration
_original_functions: dict[str, Any] = {}


def _get_request_id() -> str:
    """Generate a unique request ID."""
    global _request_counter
    with _log_lock:
        _request_counter += 1
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        return f"{timestamp}_{_request_counter:06d}"


def _mask_sensitive_value(value: str) -> str:
    """Mask sensitive values, showing only first and last 2 characters."""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def _process_headers(headers: Optional[dict]) -> Optional[dict]:
    """Mask sensitive header values if masking is enabled."""
    if not headers or not _mask_headers_enabled:
        return headers

    masked = {}
    for key, value in headers.items():
        key_lower = key.lower()
        should_mask = any(sensitive in key_lower for sensitive in SENSITIVE_HEADERS)
        if should_mask and value:
            masked[key] = _mask_sensitive_value(str(value))
        else:
            masked[key] = value
    return masked


def _format_body(body: Any, max_length: int = 2000) -> str:
    """Format request/response body for logging."""
    if body is None:
        return "<empty>"

    if isinstance(body, bytes):
        try:
            body = body.decode("utf-8")
        except UnicodeDecodeError:
            return f"<binary data: {len(body)} bytes>"

    if isinstance(body, (dict, list)):
        try:
            formatted = json.dumps(body, indent=2, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            formatted = str(body)
    else:
        formatted = str(body)

    if len(formatted) > max_length:
        return formatted[:max_length] + f"... <truncated, total {len(formatted)} chars>"
    return formatted


def _get_caller_info() -> str:
    """Get information about the caller (custom node) making the request."""
    for frame_info in traceback.extract_stack():
        filename = frame_info.filename
        # Look for custom_nodes in the path
        if "custom_nodes" in filename:
            # Extract the custom node name
            parts = filename.split(os.sep)
            try:
                idx = parts.index("custom_nodes")
                if idx + 1 < len(parts):
                    node_name = parts[idx + 1]
                    return f"{node_name}:{frame_info.name}:{frame_info.lineno}"
            except (ValueError, IndexError):
                pass
        # Also check for comfy_api_nodes
        if "comfy_api_nodes" in filename:
            parts = filename.split(os.sep)
            try:
                idx = parts.index("comfy_api_nodes")
                remaining = "/".join(parts[idx:])
                return f"{remaining}:{frame_info.name}:{frame_info.lineno}"
            except (ValueError, IndexError):
                pass
    return "unknown"


def _log_request(
    request_id: str,
    method: str,
    url: str,
    headers: Optional[dict] = None,
    body: Any = None,
    caller: Optional[str] = None,
) -> None:
    """Log an outgoing HTTP request."""
    if not _enabled:
        return

    caller = caller or _get_caller_info()
    parsed_url = urlparse(url)
    host = parsed_url.netloc

    masked_headers = _process_headers(headers)

    if _log_level == "minimal":
        _logger.info(f"[{request_id}] >> {method} {url} (from: {caller})")
    elif _log_level == "standard":
        _logger.info(
            f"[{request_id}] >> {method} {host}{parsed_url.path} "
            f"(from: {caller})"
        )
        if masked_headers:
            _logger.debug(f"[{request_id}] Request Headers: {json.dumps(masked_headers, default=str)}")
    else:  # verbose
        _logger.info(f"[{request_id}] ====== OUTGOING REQUEST ======")
        _logger.info(f"[{request_id}] Method: {method}")
        _logger.info(f"[{request_id}] URL: {url}")
        _logger.info(f"[{request_id}] Caller: {caller}")
        if masked_headers:
            _logger.info(f"[{request_id}] Headers: {json.dumps(masked_headers, indent=2, default=str)}")
        if body is not None:
            _logger.info(f"[{request_id}] Body: {_format_body(body)}")

    _write_to_file(request_id, "REQUEST", {
        "method": method,
        "url": url,
        "caller": caller,
        "headers": masked_headers,
        "body": _format_body(body) if _log_level == "verbose" else None,
    })


def _log_response(
    request_id: str,
    status_code: int,
    headers: Optional[dict] = None,
    body: Any = None,
    elapsed_ms: Optional[float] = None,
    error: Optional[str] = None,
) -> None:
    """Log an HTTP response."""
    if not _enabled:
        return

    masked_headers = _process_headers(headers)
    elapsed_str = f" ({elapsed_ms:.0f}ms)" if elapsed_ms else ""

    if error:
        _logger.warning(f"[{request_id}] << ERROR: {error}{elapsed_str}")
    elif _log_level == "minimal":
        _logger.info(f"[{request_id}] << {status_code}{elapsed_str}")
    elif _log_level == "standard":
        status_text = "OK" if 200 <= status_code < 300 else "ERROR" if status_code >= 400 else "REDIRECT"
        _logger.info(f"[{request_id}] << {status_code} {status_text}{elapsed_str}")
    else:  # verbose
        _logger.info(f"[{request_id}] ====== RESPONSE ======")
        _logger.info(f"[{request_id}] Status: {status_code}{elapsed_str}")
        if masked_headers:
            _logger.info(f"[{request_id}] Headers: {json.dumps(masked_headers, indent=2, default=str)}")
        if body is not None:
            _logger.info(f"[{request_id}] Body: {_format_body(body)}")

    _write_to_file(request_id, "RESPONSE", {
        "status_code": status_code,
        "elapsed_ms": elapsed_ms,
        "headers": masked_headers if _log_level == "verbose" else None,
        "body": _format_body(body) if _log_level == "verbose" else None,
        "error": error,
    })


def _write_to_file(request_id: str, phase: str, data: dict) -> None:
    """Write log entry to file if configured."""
    if not _log_file_path:
        return

    try:
        with _log_lock:
            with open(_log_file_path, "a", encoding="utf-8") as f:
                entry = {
                    "timestamp": datetime.datetime.now().isoformat(),
                    "request_id": request_id,
                    "phase": phase,
                    **{k: v for k, v in data.items() if v is not None},
                }
                f.write(json.dumps(entry, default=str) + "\n")
    except Exception as e:
        _logger.debug(f"Failed to write to log file: {e}")


def _get_log_directory() -> str:
    """Get the network log directory."""
    base_temp_dir = folder_paths.get_temp_directory()
    log_dir = os.path.join(base_temp_dir, "network_logs")
    try:
        os.makedirs(log_dir, exist_ok=True)
    except Exception as e:
        _logger.error(f"Error creating network log directory {log_dir}: {e}")
        return base_temp_dir
    return log_dir


# =============================================================================
# Monkey-patching for requests library
# =============================================================================

def _patch_requests() -> bool:
    """Patch the requests library to intercept HTTP calls."""
    try:
        import requests
        from requests import Session

        if "requests.Session.request" in _original_functions:
            return True  # Already patched

        original_request = Session.request
        _original_functions["requests.Session.request"] = original_request

        @functools.wraps(original_request)
        def patched_request(self, method, url, **kwargs):
            import time
            request_id = _get_request_id()
            headers = kwargs.get("headers", {})
            if hasattr(self, "headers"):
                headers = {**self.headers, **headers}

            body = kwargs.get("data") or kwargs.get("json")
            _log_request(request_id, method.upper(), url, headers, body)

            start_time = time.time()
            try:
                response = original_request(self, method, url, **kwargs)
                elapsed_ms = (time.time() - start_time) * 1000

                resp_headers = dict(response.headers) if response.headers else None
                resp_body = None
                if _log_level == "verbose":
                    try:
                        resp_body = response.text[:5000] if hasattr(response, "text") else None
                    except Exception:
                        resp_body = "<unable to read response body>"

                _log_response(request_id, response.status_code, resp_headers, resp_body, elapsed_ms)
                return response
            except Exception as e:
                elapsed_ms = (time.time() - start_time) * 1000
                _log_response(request_id, 0, error=str(e), elapsed_ms=elapsed_ms)
                raise

        Session.request = patched_request
        _logger.debug("Successfully patched requests library")
        return True

    except ImportError:
        _logger.debug("requests library not available, skipping patch")
        return False
    except Exception as e:
        _logger.warning(f"Failed to patch requests library: {e}")
        return False


# =============================================================================
# Monkey-patching for urllib3 library
# =============================================================================

def _patch_urllib3() -> bool:
    """Patch urllib3 to intercept HTTP calls."""
    try:
        import urllib3

        if "urllib3.HTTPConnectionPool.urlopen" in _original_functions:
            return True

        original_urlopen = urllib3.HTTPConnectionPool.urlopen
        _original_functions["urllib3.HTTPConnectionPool.urlopen"] = original_urlopen

        @functools.wraps(original_urlopen)
        def patched_urlopen(self, method, url, body=None, headers=None, **kwargs):
            import time
            request_id = _get_request_id()
            full_url = f"{self.scheme}://{self.host}:{self.port}{url}"

            _log_request(request_id, method, full_url, dict(headers) if headers else None, body)

            start_time = time.time()
            try:
                response = original_urlopen(self, method, url, body=body, headers=headers, **kwargs)
                elapsed_ms = (time.time() - start_time) * 1000

                resp_headers = dict(response.headers) if response.headers else None
                _log_response(request_id, response.status, resp_headers, elapsed_ms=elapsed_ms)
                return response
            except Exception as e:
                elapsed_ms = (time.time() - start_time) * 1000
                _log_response(request_id, 0, error=str(e), elapsed_ms=elapsed_ms)
                raise

        urllib3.HTTPConnectionPool.urlopen = patched_urlopen
        _logger.debug("Successfully patched urllib3 library")
        return True

    except ImportError:
        _logger.debug("urllib3 library not available, skipping patch")
        return False
    except Exception as e:
        _logger.warning(f"Failed to patch urllib3 library: {e}")
        return False


# =============================================================================
# Monkey-patching for aiohttp library
# =============================================================================

def _patch_aiohttp() -> bool:
    """Patch aiohttp to intercept HTTP calls."""
    try:
        import aiohttp

        if "aiohttp.ClientSession._request" in _original_functions:
            return True

        original_request = aiohttp.ClientSession._request
        _original_functions["aiohttp.ClientSession._request"] = original_request

        @functools.wraps(original_request)
        async def patched_request(self, method, str_or_url, **kwargs):
            import time
            request_id = _get_request_id()
            url = str(str_or_url)
            headers = kwargs.get("headers", {})
            body = kwargs.get("data") or kwargs.get("json")

            _log_request(request_id, method.upper(), url, dict(headers) if headers else None, body)

            start_time = time.time()
            try:
                response = await original_request(self, method, str_or_url, **kwargs)
                elapsed_ms = (time.time() - start_time) * 1000

                resp_headers = dict(response.headers) if response.headers else None
                _log_response(request_id, response.status, resp_headers, elapsed_ms=elapsed_ms)
                return response
            except Exception as e:
                elapsed_ms = (time.time() - start_time) * 1000
                _log_response(request_id, 0, error=str(e), elapsed_ms=elapsed_ms)
                raise

        aiohttp.ClientSession._request = patched_request
        _logger.debug("Successfully patched aiohttp library")
        return True

    except ImportError:
        _logger.debug("aiohttp library not available, skipping patch")
        return False
    except Exception as e:
        _logger.warning(f"Failed to patch aiohttp library: {e}")
        return False


# =============================================================================
# Monkey-patching for httpx library
# =============================================================================

def _patch_httpx() -> bool:
    """Patch httpx to intercept HTTP calls."""
    try:
        import httpx

        # Patch sync client
        if "httpx.Client.send" not in _original_functions:
            original_send = httpx.Client.send
            _original_functions["httpx.Client.send"] = original_send

            @functools.wraps(original_send)
            def patched_send(self, request, **kwargs):
                import time
                request_id = _get_request_id()
                url = str(request.url)
                headers = dict(request.headers) if request.headers else None

                body = None
                if hasattr(request, "content") and request.content:
                    try:
                        body = request.content.decode("utf-8") if isinstance(request.content, bytes) else request.content
                    except Exception:
                        body = "<binary content>"

                _log_request(request_id, request.method, url, headers, body)

                start_time = time.time()
                try:
                    response = original_send(self, request, **kwargs)
                    elapsed_ms = (time.time() - start_time) * 1000

                    resp_headers = dict(response.headers) if response.headers else None
                    _log_response(request_id, response.status_code, resp_headers, elapsed_ms=elapsed_ms)
                    return response
                except Exception as e:
                    elapsed_ms = (time.time() - start_time) * 1000
                    _log_response(request_id, 0, error=str(e), elapsed_ms=elapsed_ms)
                    raise

            httpx.Client.send = patched_send

        # Patch async client
        if "httpx.AsyncClient.send" not in _original_functions:
            original_async_send = httpx.AsyncClient.send
            _original_functions["httpx.AsyncClient.send"] = original_async_send

            @functools.wraps(original_async_send)
            async def patched_async_send(self, request, **kwargs):
                import time
                request_id = _get_request_id()
                url = str(request.url)
                headers = dict(request.headers) if request.headers else None

                body = None
                if hasattr(request, "content") and request.content:
                    try:
                        body = request.content.decode("utf-8") if isinstance(request.content, bytes) else request.content
                    except Exception:
                        body = "<binary content>"

                _log_request(request_id, request.method, url, headers, body)

                start_time = time.time()
                try:
                    response = await original_async_send(self, request, **kwargs)
                    elapsed_ms = (time.time() - start_time) * 1000

                    resp_headers = dict(response.headers) if response.headers else None
                    _log_response(request_id, response.status_code, resp_headers, elapsed_ms=elapsed_ms)
                    return response
                except Exception as e:
                    elapsed_ms = (time.time() - start_time) * 1000
                    _log_response(request_id, 0, error=str(e), elapsed_ms=elapsed_ms)
                    raise

            httpx.AsyncClient.send = patched_async_send

        _logger.debug("Successfully patched httpx library")
        return True

    except ImportError:
        _logger.debug("httpx library not available, skipping patch")
        return False
    except Exception as e:
        _logger.warning(f"Failed to patch httpx library: {e}")
        return False


# =============================================================================
# Monkey-patching for standard library urllib
# =============================================================================

def _patch_urllib() -> bool:
    """Patch standard library urllib to intercept HTTP calls."""
    try:
        import urllib.request

        if "urllib.request.urlopen" in _original_functions:
            return True

        original_urlopen = urllib.request.urlopen
        _original_functions["urllib.request.urlopen"] = original_urlopen

        @functools.wraps(original_urlopen)
        def patched_urlopen(url, data=None, timeout=None, **kwargs):
            import time
            request_id = _get_request_id()

            if isinstance(url, urllib.request.Request):
                method = url.get_method()
                actual_url = url.full_url
                headers = dict(url.headers)
            else:
                method = "POST" if data else "GET"
                actual_url = url
                headers = None

            _log_request(request_id, method, actual_url, headers, data)

            start_time = time.time()
            try:
                # Handle different function signatures
                if timeout is not None:
                    response = original_urlopen(url, data=data, timeout=timeout, **kwargs)
                else:
                    response = original_urlopen(url, data=data, **kwargs)
                elapsed_ms = (time.time() - start_time) * 1000

                resp_headers = dict(response.headers) if hasattr(response, "headers") else None
                status_code = response.getcode() if hasattr(response, "getcode") else 200
                _log_response(request_id, status_code, resp_headers, elapsed_ms=elapsed_ms)
                return response
            except Exception as e:
                elapsed_ms = (time.time() - start_time) * 1000
                _log_response(request_id, 0, error=str(e), elapsed_ms=elapsed_ms)
                raise

        urllib.request.urlopen = patched_urlopen
        _logger.debug("Successfully patched urllib.request library")
        return True

    except Exception as e:
        _logger.warning(f"Failed to patch urllib.request: {e}")
        return False


# =============================================================================
# Public API
# =============================================================================

def enable(
    log_level: str = "standard",
    mask_headers: bool = True,
    log_file: Optional[str] = None,
) -> dict[str, bool]:
    """
    Enable network traffic logging.

    Args:
        log_level: One of "minimal", "standard", or "verbose"
        mask_headers: Whether to mask sensitive header values
        log_file: Optional path to log file. If None, uses temp directory.

    Returns:
        Dict of library name to patch success status
    """
    global _enabled, _log_level, _mask_headers_enabled, _log_file_path

    _enabled = True
    _log_level = log_level
    _mask_headers_enabled = mask_headers

    if log_file:
        _log_file_path = log_file
    else:
        log_dir = _get_log_directory()
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        _log_file_path = os.path.join(log_dir, f"network_traffic_{timestamp}.jsonl")

    _logger.info(f"Network traffic logging enabled (level: {log_level})")
    _logger.info(f"Network traffic log file: {_log_file_path}")

    # Apply patches to available libraries
    results = {
        "requests": _patch_requests(),
        "urllib3": _patch_urllib3(),
        "aiohttp": _patch_aiohttp(),
        "httpx": _patch_httpx(),
        "urllib": _patch_urllib(),
    }

    patched = [lib for lib, success in results.items() if success]
    _logger.info(f"Patched HTTP libraries: {', '.join(patched) if patched else 'none'}")

    return results


def disable() -> None:
    """Disable network traffic logging and restore original functions."""
    global _enabled

    _enabled = False

    # Restore original functions
    for name, func in _original_functions.items():
        try:
            parts = name.rsplit(".", 1)
            if len(parts) == 2:
                module_path, attr_name = parts[0], parts[1]
                # Navigate to the parent object
                parent_parts = module_path.split(".")
                module_name = parent_parts[0]

                import importlib
                module = importlib.import_module(module_name)
                obj = module
                for part in parent_parts[1:]:
                    obj = getattr(obj, part)
                setattr(obj, attr_name, func)
        except Exception as e:
            _logger.debug(f"Failed to restore {name}: {e}")

    _original_functions.clear()
    _logger.info("Network traffic logging disabled")


def is_enabled() -> bool:
    """Check if network traffic logging is enabled."""
    return _enabled


def get_log_file_path() -> Optional[str]:
    """Get the current log file path."""
    return _log_file_path


def get_stats() -> dict:
    """Get statistics about logged requests."""
    return {
        "enabled": _enabled,
        "log_level": _log_level,
        "mask_headers_enabled": _mask_headers_enabled,
        "log_file": _log_file_path,
        "total_requests": _request_counter,
        "patched_libraries": list(_original_functions.keys()),
    }
