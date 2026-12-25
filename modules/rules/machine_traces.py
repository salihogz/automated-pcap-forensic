# modules/rules/machine_traces.py
"""Belirli sunucu adlarını kullanan makinelerin izleri (madencilik, uzaktan yönetim, Tor)."""
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from modules.app_layer.reader import TlsHandshake
from modules.rules.context import DetectionContext
from modules.rules.dns_names import dns_client


@dataclass(slots=True)
class MachineTrace:
    """Tek bir makinenin kullandığı adlar ve izlerin zaman aralığı."""

    names: set[str] = field(default_factory=set)
    first_seen: float = float("inf")
    last_seen: float = 0.0

    def seen(self, moment: float) -> None:
        self.first_seen = min(self.first_seen, moment)
        self.last_seen = max(self.last_seen, moment)


def names_asked(ctx: DetectionContext, matches: Callable[[str], bool]) -> Iterator[tuple[str, str, float]]:
    """DNS'te sorulan ve koşula uyan adlar: (soran makine, ad, zaman)."""
    for raw_name, packets in ctx.query_domains.items():
        name = raw_name.rstrip(".")
        if not matches(name):
            continue
        for packet in packets:
            client = dns_client(packet)
            # Kurumun DNS sunucusu istemcilerin sorularını kendi adına yineler. Yanıt veren
            # adres bu yüzden sorgu sahibi sayılmaz; asıl soran istemci sayılır.
            if client is not None and client not in ctx.resolvers and packet.epoch_time > 0:
                yield client, name, packet.epoch_time


def names_contacted(ctx: DetectionContext, matches: Callable[[str], bool]) -> Iterator[tuple[str, str, float]]:
    """TLS ClientHello'da geçen ve koşula uyan adlar: (istemci, ad, zaman)."""
    for packet in ctx.app_packets:
        app = packet.app
        if not isinstance(app, TlsHandshake) or app.client_hello is None or not app.client_hello.sni:
            continue
        name = app.client_hello.sni.lower().rstrip(".")
        # ClientHello'yu yalnız istemci gönderir; yön için SYN'in görülmesi gerekmez.
        if packet.src_ip is not None and packet.epoch_time > 0 and matches(name):
            yield packet.src_ip, name, packet.epoch_time
