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
from modules.app_layer.ftp import LOGIN_PORTS, LoginCommand, read_login_command
from modules.app_layer.http import HttpMessage
from modules.app_layer.http_streams import HttpAssembler
from modules.app_layer.kerberos import KerberosMessage, read_kerberos
from modules.app_layer.nbns import NbnsMessage, read_nbns
from modules.app_layer.router_advert import RouterAdvert, read_router_advert
from modules.app_layer.smb import SmbMessage, read_smb
from modules.app_layer.snmp import SnmpMessage, read_snmp
from modules.app_layer.stratum import StratumMessage, read_stratum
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

_JSON_START = 0x7B  # Stratum satırları "{" ile başlar
_NBNS_PORT = 137
_DHCP_PORTS = frozenset({67, 68})
# LLMNR ve mDNS. Port 53 burada yoktur: DNS'i `fast_dns` okur, ikinci okuma
# DNS ağırlıklı kayıtta ayrıştırmayı belirgin yavaşlatırdı.
_LOCAL_NAME_PORTS = frozenset({5355, 5353})
_SMB_PORTS = frozenset({139, 445})
_SNMP_PORT = 161
_KERBEROS_PORT = 88
_UDP_PORTS = _LOCAL_NAME_PORTS | _DHCP_PORTS | {_NBNS_PORT, _SNMP_PORT, _KERBEROS_PORT}


@dataclass(frozen=True, slots=True)
class TlsHandshake:
    """Bir yönün el sıkışması; el sıkışmayı TAMAMLAYAN pakete yazılır."""

    client_hello: ClientHello | None = None
    server_hello: ServerHello | None = None
    certificate: CertificateInfo | None = None


type AppMessage = (
    HttpMessage | TlsHandshake | DnsHeader | NbnsMessage | DhcpMessage | ArpMessage | RouterAdvert
    | StratumMessage | SmbMessage | SnmpMessage | KerberosMessage | LoginCommand
)


class AppReader:
    """Tek bir kaydın uygulama katmanını okur; TLS ve HTTP parçaları için durum tutar."""

    def __init__(self) -> None:
        self._handshakes = HandshakeAssembler()
        self._finished = self._handshakes.finished
        self.http = HttpAssembler()
        self._http_waiting = self.http.waiting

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
                or first_byte == _JSON_START
                or (first_byte == 0 and (src_port in _SMB_PORTS or dst_port in _SMB_PORTS))
                or src_port == _KERBEROS_PORT or dst_port == _KERBEROS_PORT
                or (key := (src_ip, src_port, dst_ip, dst_port)) not in self._finished
                or key in self._http_waiting
            )
        return src_port in _UDP_PORTS or dst_port in _UDP_PORTS

    def read_tcp(
        self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, sequence: int, payload: bytes
    ) -> AppMessage | None:
        """TCP yükündeki uygulama mesajı; TLS'te el sıkışmasını tamamlayan pakette, tanınmazsa None."""
        if not payload:
            return None
        if payload[0] == 0 and (src_port in _SMB_PORTS or dst_port in _SMB_PORTS):
            return read_smb(payload)
        # None dönerse denemeler sürer: 88. portta web sunucusu çalıştıranlar vardır.
        if (
            (src_port == _KERBEROS_PORT or dst_port == _KERBEROS_PORT)
            and (kerberos := read_kerberos(payload)) is not None
        ):
            return kerberos
        if dst_port in LOGIN_PORTS and (login := read_login_command(payload)) is not None:
            return login
        key = (src_ip, src_port, dst_ip, dst_port)
        if key in self._http_waiting or 65 <= payload[0] <= 90:
            is_http, http = self.http.feed(key, sequence, payload)
            if is_http:
                return http
        if payload[0] == _JSON_START and (stratum := read_stratum(payload)) is not None:
            return stratum
        handshake = self._handshakes.feed(key, sequence, payload)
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
        if src_port == _SNMP_PORT or dst_port == _SNMP_PORT:
            return read_snmp(payload)
        if src_port == _KERBEROS_PORT or dst_port == _KERBEROS_PORT:
            return read_kerberos(payload)
        return None

    @staticmethod
    def read_arp(packet: bytes) -> AppMessage | None:
        return read_arp(packet)

    @staticmethod
    def read_icmpv6(message: bytes) -> AppMessage | None:
        return read_router_advert(message)
