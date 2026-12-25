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
from modules.app_layer.http_streams import HTTP
from modules.app_layer.kerberos import KerberosMessage, measure_kerberos, read_kerberos, starts_kerberos
from modules.app_layer.login_steps import SMTP_PORTS, TELNET_PORTS, LoginStep, read_login_step
from modules.app_layer.mail_login import IMAP_PORT, ImapLogin, ImapRefusal, read_imap
from modules.app_layer.message_streams import Check, MessageAssembler, Protocol
from modules.app_layer.nbns import NbnsMessage, read_nbns
from modules.app_layer.router_advert import RouterAdvert, read_router_advert
from modules.app_layer.segments import SEQUENCE_SPACE
from modules.app_layer.smb import SmbMessage, measure_smb, read_smb, starts_smb
from modules.app_layer.snmp import SnmpMessage, read_snmp
from modules.app_layer.stratum import StratumMessage, measure_stratum, read_stratum, starts_stratum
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
_SMB_PORTS = frozenset({139, 445})
_SNMP_PORT = 161
_KERBEROS_PORT = 88
_UDP_PORTS = _LOCAL_NAME_PORTS | _DHCP_PORTS | {_NBNS_PORT, _SNMP_PORT, _KERBEROS_PORT}
_TCP_PROTOCOLS = (
    Protocol(read_smb, starts_smb, measure_smb, ports=_SMB_PORTS),
    Protocol(read_kerberos, starts_kerberos, measure_kerberos, ports=frozenset({_KERBEROS_PORT})),
    HTTP,
    Protocol(read_stratum, starts_stratum, measure_stratum),
)
# Kerberos çerçevesi ve posta/dosya komutları her baytla başlayabilir ("pass x" küçük harfle de geçerli).
_STEP_PORTS = LOGIN_PORTS | SMTP_PORTS | TELNET_PORTS | {IMAP_PORT}
_ANY_BYTE_PORTS = _STEP_PORTS | {_KERBEROS_PORT}
# İlk baytı bunlardan olan yük her bağlantıda okunur: HTTP yöntemi ya da "HTTP/", TLS el
# sıkışması, Stratum'un "{" ile başlayan satırı.
_FIRST_BYTES = frozenset({*range(65, 91), HANDSHAKE_RECORD, 0x7B})


@dataclass(frozen=True, slots=True)
class TlsHandshake:
    """Bir yönün el sıkışması; el sıkışmayı TAMAMLAYAN pakete yazılır."""

    client_hello: ClientHello | None = None
    server_hello: ServerHello | None = None
    certificate: CertificateInfo | None = None


type AppMessage = (
    HttpMessage | TlsHandshake | DnsHeader | NbnsMessage | DhcpMessage | ArpMessage | RouterAdvert
    | StratumMessage | SmbMessage | SnmpMessage | KerberosMessage | LoginCommand | LoginStep | ImapLogin | ImapRefusal
)


class AppReader:
    """Tek bir kaydın uygulama katmanını okur; bölünmüş TCP mesajları için durum tutar."""

    def __init__(self) -> None:
        self._handshakes = HandshakeAssembler()
        self._finished = self._handshakes.finished
        self.messages = MessageAssembler(_TCP_PROTOCOLS)
        self._tracked = self.messages.tracked

    def wants(
        self, transport: str | None, src_ip: str, src_port: int, dst_ip: str, dst_port: int, first_byte: int
    ) -> bool:
        """Yükün okunmaya değip değmediği; paketlerin çoğu (şifreli veri) burada elenir.

        Yalnız eleme yapar: True dönmesi yükün tanındığı anlamına gelmez, ama False
        dönen yükte `read_tcp`/`read_udp` da mutlaka None verir.
        """
        if transport == "TCP":
            return (
                first_byte in _FIRST_BYTES
                or (first_byte == 0 and (src_port in _SMB_PORTS or dst_port in _SMB_PORTS))
                or src_port in _ANY_BYTE_PORTS or dst_port in _ANY_BYTE_PORTS
                or (key := (src_ip, src_port, dst_ip, dst_port)) not in self._finished
                or key in self._tracked
            )
        return src_port in _UDP_PORTS or dst_port in _UDP_PORTS

    def begin(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, sequence: int) -> None:
        """SYN ya da SYN-ACK: bu yönün ilk veri baytının yeri belli oldu."""
        self.messages.begin((src_ip, src_port, dst_ip, dst_port), (sequence + 1) % SEQUENCE_SPACE)

    def read_tcp(
        self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, sequence: int, payload: bytes,
        check: Check | None = None,
    ) -> AppMessage | None:
        """TCP yükündeki uygulama mesajı; TLS'te el sıkışmasını tamamlayan pakette, tanınmazsa None.

        `check` paketin TCP sağlamasını denetler; yalnız aynı baytlar iki farklı içerikle gelince çağrılır.
        """
        if not payload:
            return None
        if dst_port in LOGIN_PORTS and (login := read_login_command(payload)) is not None:
            return login
        key = (src_ip, src_port, dst_ip, dst_port)
        is_message, message = self.messages.feed(key, sequence, payload, check)
        if message is not None:
            return message
        if not is_message and (tls := self._read_handshake(key, sequence, payload)) is not None:
            return tls
        # Adımlar EN SON denenir: Telnet portuna giden her yazı tuş sayıldığından, komut
        # çalıştırma isteği ya da madenci yalnız 23 portunu seçerek bütün kurallardan kaçıyordu.
        if dst_port in _STEP_PORTS or src_port in _STEP_PORTS:
            if (step := read_login_step(payload, src_port, dst_port)) is not None:
                return step
            if IMAP_PORT in (src_port, dst_port):
                return read_imap(payload, src_port == IMAP_PORT)
        return None

    def _read_handshake(self, key: tuple[str, int, str, int], sequence: int, payload: bytes) -> TlsHandshake | None:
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
