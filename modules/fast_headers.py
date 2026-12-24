# modules/fast_headers.py
"""Ham bayttan başlık okuma ve port tabanlı protokol kestirimi."""


def application_from_ports(
    src_port: int | None, dst_port: int | None, transport_protocol: str | None
) -> str | None:
    """Uygulama protokolünü yalnızca port numaralarından kestirir.

    `transport_protocol` dikkate alınır: HTTP/TLS/SSH/FTP
    yalnızca TCP üzerinde anlamlıdır. Bunun kontrol edilmemesi, günümüzde
    çok yaygın olan QUIC/HTTP3 trafiğini (UDP/443, örn. Cloudflare/Google
    CDN'leri) "TLS" olarak yanlış sınıflandırıyordu — TLS'in kendisi
    yalnızca TCP üzerinde koşar, QUIC ise kendi (UDP tabanlı) şifreleme
    katmanına sahiptir ve raporlarda ayrı bir protokol olarak görünmelidir.
    """
    ports = {src_port, dst_port} - {None}
    is_tcp = transport_protocol == "TCP"

    if 53 in ports:
        return "DNS"
    if (443 in ports or 8443 in ports) and not is_tcp:
        return "QUIC"
    if (80 in ports or 8080 in ports) and is_tcp:
        return "HTTP"
    if (443 in ports or 8443 in ports) and is_tcp:
        return "TLS"
    if 22 in ports and is_tcp:
        return "SSH"
    if (21 in ports or 20 in ports) and is_tcp:
        return "FTP"
    if 67 in ports or 68 in ports:
        return "DHCP"
    if 123 in ports:
        return "NTP"
    if 161 in ports or 162 in ports:
        return "SNMP"

    return None
