# modules/app_layer/reader.py
"""
Automated PCAP Forensic Analysis Tool - Yükü doğru uygulama okuyucusuna yönlendirme.

Ayrıştırıcının iki yolu da (hızlı başlık okuma ve Scapy) buraya aynı baytları verir;
böylece bir paketin uygulama bilgisi hangi yoldan geçtiğine göre değişmez.
"""
from dataclasses import dataclass

from modules.app_layer.arp import ArpMessage, read_arp
from modules.app_layer.dhcp import DhcpMessage, read_dhcp
from modules.app_layer.dns_header import DnsHeader, read_dns_header
from modules.app_layer.http import HttpMessage, read_http
from modules.app_layer.nbns import NbnsMessage, read_nbns
from modules.app_layer.router_advert import RouterAdvert, read_router_advert
from modules.app_layer.streams import HandshakeAssembler
from modules.app_layer.tls import (
    HANDSHAKE_RECORD,
    CertificateInfo,
    ClientHello,
    ServerHello,
    read_certificate,
    read_client_hello,
    read_server_hello,
)

_NBNS_PORT = 137
_DHCP_PORTS = frozenset({67, 68})
# LLMNR ve mDNS. Port 53 burada yoktur: DNS'i `fast_dns` okur, ikinci okuma
# DNS ağırlıklı kayıtta ayrıştırmayı belirgin yavaşlatırdı.
_LOCAL_NAME_PORTS = frozenset({5355, 5353})
_UDP_PORTS = _LOCAL_NAME_PORTS | _DHCP_PORTS | {_NBNS_PORT}


@dataclass(frozen=True, slots=True)
class TlsHandshake:
    """Bir yönün el sıkışması; el sıkışmayı TAMAMLAYAN pakete yazılır."""

    client_hello: ClientHello | None = None
    server_hello: ServerHello | None = None
    certificate: CertificateInfo | None = None


type AppMessage = (
    HttpMessage | TlsHandshake | DnsHeader | NbnsMessage | DhcpMessage | ArpMessage | RouterAdvert
)


class AppReader:
    """Tek bir kaydın uygulama katmanını okur; TLS parçaları için durum tutar."""

    def __init__(self) -> None:
        self._handshakes = HandshakeAssembler()
        self._finished = self._handshakes.finished

    def wants(
        self, transport: str | None, src_ip: str, src_port: int, dst_ip: str, dst_port: int, first_byte: int
    ) -> bool:
        """Yükün okunmaya değip değmediği; paketlerin çoğu (şifreli veri) burada elenir.

        Yalnız eleme yapar: True dönmesi yükün tanındığı anlamına gelmez, ama False
        dönen yükte `read_tcp`/`read_udp` da mutlaka None verir.
        """
        if transport == "TCP":
            return (
                65 <= first_byte <= 90  # HTTP yöntemi ya da "HTTP/"
                or first_byte == HANDSHAKE_RECORD
                or (src_ip, src_port, dst_ip, dst_port) not in self._finished
            )
        return src_port in _UDP_PORTS or dst_port in _UDP_PORTS

    def read_tcp(
        self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, sequence: int, payload: bytes
    ) -> AppMessage | None:
        """TCP yükü HTTP başlığıyla başlıyorsa ya da bir TLS el sıkışmasını tamamlıyorsa bilgisi."""
        if not payload:
            return None
        if (http := read_http(payload)) is not None:
            return http
        handshake = self._handshakes.feed((src_ip, src_port, dst_ip, dst_port), sequence, payload)
        if handshake is None:
            return None
        if (client := read_client_hello(handshake)) is not None:
            return TlsHandshake(client_hello=client)
        server, certificate = read_server_hello(handshake), read_certificate(handshake)
        if server is None and certificate is None:
            return None
        return TlsHandshake(server_hello=server, certificate=certificate)

    @staticmethod
    def read_udp(src_port: int, dst_port: int, payload: bytes) -> AppMessage | None:
        """Yalnız yerel ağ protokolleri; portları sabittir, başka portta anlamları yoktur."""
        if src_port in _LOCAL_NAME_PORTS or dst_port in _LOCAL_NAME_PORTS:
            return read_dns_header(payload)
        if dst_port == _NBNS_PORT or src_port == _NBNS_PORT:
            return read_nbns(payload)
        if dst_port in _DHCP_PORTS:
            return read_dhcp(payload)
        return None

    @staticmethod
    def read_arp(packet: bytes) -> AppMessage | None:
        return read_arp(packet)

    @staticmethod
    def read_icmpv6(message: bytes) -> AppMessage | None:
        return read_router_advert(message)
