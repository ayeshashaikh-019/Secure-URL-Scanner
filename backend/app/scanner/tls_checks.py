from __future__ import annotations
import socket
import ssl
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from app.scanner.url_safety import resolve_public_ips, UnsafeTarget


def inspect_tls(hostname: str, port: int, timeout: float = 5.0) -> dict:
    result = {"available": False, "valid": False, "hostname": hostname, "issuer": None,
              "subject": None, "not_before": None, "not_after": None, "days_remaining": None,
              "error": None}
    try:
        addresses = resolve_public_ips(hostname, port, timeout)
    except UnsafeTarget:
        raise
    except Exception as exc:
        result["error"] = f"DNS lookup unavailable: {type(exc).__name__}"
        return result
    last_error = None
    for address in addresses:
        raw_socket = None
        try:
            raw_socket = socket.create_connection((address, port), timeout=timeout)
            context = ssl.create_default_context()
            with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
                cert_der = tls_socket.getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(cert_der, default_backend())
                now = datetime.now(timezone.utc)
                not_before = getattr(cert, "not_valid_before_utc", cert.not_valid_before.replace(tzinfo=timezone.utc))
                not_after = getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=timezone.utc))
                result.update({"available": True, "valid": not_before <= now <= not_after,
                    "issuer": cert.issuer.rfc4514_string()[:250],
                    "subject": cert.subject.rfc4514_string()[:250],
                    "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
                    "days_remaining": (not_after - now).days, "protocol": tls_socket.version(),
                    "error": None})
                return result
        except ssl.SSLCertVerificationError as exc:
            last_error = f"Certificate validation failed: {exc.verify_message[:180]}"
            # A second non-verifying handshake is used only to retrieve the
            # presented certificate metadata. It never marks the certificate valid.
            try:
                if raw_socket is not None:
                    raw_socket.close()
                raw_socket = socket.create_connection((address, port), timeout=timeout)
                loose = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                loose.check_hostname = False
                loose.verify_mode = ssl.CERT_NONE
                with loose.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
                    cert_der = tls_socket.getpeercert(binary_form=True)
                    cert = x509.load_der_x509_certificate(cert_der, default_backend())
                    result.update({"available": True, "valid": False,
                        "issuer": cert.issuer.rfc4514_string()[:250],
                        "subject": cert.subject.rfc4514_string()[:250],
                        "not_before": getattr(cert, "not_valid_before_utc", cert.not_valid_before.replace(tzinfo=timezone.utc)).isoformat(),
                        "not_after": getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=timezone.utc)).isoformat(),
                        "error": last_error})
                    return result
            except Exception:
                pass
        except (OSError, ssl.SSLError, ValueError) as exc:
            last_error = f"TLS connection unavailable: {type(exc).__name__}"
        finally:
            try:
                if raw_socket is not None:
                    raw_socket.close()
            except Exception:
                pass
    result["error"] = last_error or "TLS connection could not be established."
    return result
