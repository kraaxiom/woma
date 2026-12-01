# core/sniffer.py
"""
WOMA - Capture de paquets sur le réseau local (kra sniff)
Version: Production 1.0

Objectif : capturer et résumer le trafic réseau visible depuis la machine
qui exécute WOMA, pour analyse défensive/pentest sur un réseau que
l'opérateur est autorisé à auditer.

Comme pour le miroir d'écran Android (core/mirror_agent.py), WOMA
N'IMPLÉMENTE PAS de pipeline de capture lui-même — reconstruire un décodeur
protocolaire complet (Ethernet/IP/TCP/UDP/DNS/HTTP/TLS...) reviendrait à
recoder Wireshark. WOMA orchestre `tshark` (CLI de Wireshark, pilote npcap
inclus à l'installation) :

1. Capture RAW vers un fichier .pcapng (utilisable tel quel dans Wireshark
   pour une inspection complète et indépendante — jamais un résumé WOMA
   comme seule source de vérité).
2. Relecture du même fichier en JSON pour produire un résumé lisible dans
   le terminal (adresses, protocole, taille — jamais le contenu applicatif
   complet, pour rester un résumé et non un outil d'exfiltration de
   contenu).

Bornes strictes et non contournables (durée/nombre de paquets max) pour
qu'une capture ne devienne jamais un outil de surveillance silencieuse en
arrière-plan.
"""

import asyncio
import json
import re
import shutil
import time
from pathlib import Path
from typing import Dict, List, Optional

MAX_DURATION = 120     # secondes
MAX_PACKETS = 2000
MAX_DISPLAYED = 500    # paquets résumés dans le terminal (le .pcapng garde tout)

_IFACE_LINE_RE = re.compile(r'^(\d+)\.\s+(\S+)(?:\s+\(([^)]*)\))?')
_BPF_MAX_LEN = 300


def _tshark_available() -> bool:
    return shutil.which('tshark') is not None


def _missing_tool_message() -> str:
    return (
        "tshark (Wireshark) introuvable dans le PATH. WOMA orchestre cet outil "
        "existant plutôt que de réimplémenter un décodeur de paquets — installez "
        "Wireshark (qui inclut tshark et le pilote npcap requis sur Windows), puis "
        "relancez WOMA. Sur Windows, la capture nécessite aussi d'exécuter WOMA en "
        "tant qu'administrateur (le pilote de capture l'exige)."
    )


def validate_bpf_filter(bpf: Optional[str]) -> Optional[str]:
    if not bpf:
        return None
    bpf = bpf.strip()
    if len(bpf) > _BPF_MAX_LEN or '\n' in bpf or '\r' in bpf:
        raise ValueError("Filtre BPF invalide (trop long ou caractères de contrôle).")
    return bpf


async def list_interfaces() -> List[Dict]:
    """`kra sniff-interfaces` — liste les interfaces capturables (nécessite
    tshark ; la capture elle-même nécessite en plus des droits administrateur
    sur Windows)."""
    if not _tshark_available():
        raise RuntimeError(_missing_tool_message())

    proc = await asyncio.create_subprocess_exec(
        'tshark', '-D', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
    text = out.decode('utf-8', errors='replace')

    interfaces = []
    for line in text.splitlines():
        m = _IFACE_LINE_RE.match(line.strip())
        if m:
            interfaces.append({
                'index': m.group(1),
                'device': m.group(2),
                'description': m.group(3) or '',
            })
    return interfaces


def _summarize_pcap_json(raw_json: str) -> List[Dict]:
    try:
        entries = json.loads(raw_json or '[]')
    except json.JSONDecodeError:
        return []

    packets = []
    for entry in entries:
        layers = (entry.get('_source') or {}).get('layers') or {}
        frame = layers.get('frame') or {}
        ip = layers.get('ip') or layers.get('ipv6') or {}
        proto_chain = (frame.get('frame.protocols') or '').split(':')
        top_proto = proto_chain[-1].upper() if proto_chain and proto_chain[-1] else '?'
        length = frame.get('frame.len')
        packets.append({
            'time_rel': frame.get('frame.time_relative'),
            'protocol': top_proto,
            'src': ip.get('ip.src') or ip.get('ipv6.src'),
            'dst': ip.get('ip.dst') or ip.get('ipv6.dst'),
            'length': int(length) if length and str(length).isdigit() else None,
        })
    return packets


async def capture(interface: str, output_dir: Path, duration: int = 30,
                   packet_count: int = 200, bpf_filter: Optional[str] = None,
                   progress_cb=None) -> Dict:
    """`kra sniff <interface>` — capture RAW vers un .pcapng (borné en durée
    ET en nombre de paquets, la première limite atteinte arrête tshark),
    puis résumé JSON du même fichier. Le .pcapng est conservé pour une
    inspection indépendante complète dans Wireshark."""
    if not _tshark_available():
        raise RuntimeError(_missing_tool_message())
    if not interface:
        raise ValueError("Interface requise (voir : kra sniff-interfaces).")

    duration = min(max(1, int(duration)), MAX_DURATION)
    packet_count = min(max(1, int(packet_count)), MAX_PACKETS)
    bpf_filter = validate_bpf_filter(bpf_filter)

    output_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime('%Y%m%d_%H%M%S')
    pcap_path = output_dir / f"capture_{ts}.pcapng"

    argv = [
        'tshark', '-i', interface,
        '-a', f'duration:{duration}',
        '-c', str(packet_count),
        '-w', str(pcap_path),
    ]
    if bpf_filter:
        argv += ['-f', bpf_filter]

    if progress_cb:
        progress_cb(f"[SNIFF] Capture sur « {interface} » — max {duration}s / {packet_count} paquets...")

    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        raise RuntimeError(_missing_tool_message())

    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=duration + 30)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise RuntimeError("tshark : délai dépassé — capture interrompue sans résultat exploitable.")

    err_text = err.decode('utf-8', errors='replace')
    if not pcap_path.exists() or pcap_path.stat().st_size == 0:
        low = err_text.lower()
        if 'permission' in low or 'access' in low or 'you don' in low:
            raise PermissionError(
                "Permission refusée par le pilote de capture (npcap) — "
                "relancez WOMA en tant qu'administrateur."
            )
        raise RuntimeError(f"tshark : {err_text.strip()[:400] or 'échec sans message'}")

    if progress_cb:
        progress_cb("[SNIFF] Capture terminée, résumé du fichier...")

    proc2 = await asyncio.create_subprocess_exec(
        'tshark', '-r', str(pcap_path), '-T', 'json', '-n',
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    out2, _ = await asyncio.wait_for(proc2.communicate(), timeout=60)
    packets = _summarize_pcap_json(out2.decode('utf-8', errors='replace'))

    proto_summary: Dict[str, int] = {}
    for p in packets:
        proto_summary[p['protocol']] = proto_summary.get(p['protocol'], 0) + 1

    return {
        'interface': interface,
        'duration': duration,
        'requested_count': packet_count,
        'bpf_filter': bpf_filter,
        'captured': len(packets),
        'packets': packets[:MAX_DISPLAYED],
        'truncated_display': len(packets) > MAX_DISPLAYED,
        'protocol_summary': proto_summary,
        'pcap_file': pcap_path.name,
        'note': (
            "Résumé produit par relecture du fichier .pcapng via tshark — seuls "
            "adresses/protocole/taille sont affichés ici (jamais le contenu applicatif "
            "complet). Le fichier .pcapng complet est conservé pour une inspection "
            "indépendante dans Wireshark, qui reste la source de vérité finale."
        ),
    }


def list_captures(output_dir: Path) -> List[Dict]:
    if not output_dir.exists():
        return []
    items = []
    for p in sorted(output_dir.glob('*.pcapng'), key=lambda x: x.stat().st_mtime, reverse=True):
        items.append({'name': p.name, 'size': p.stat().st_size, 'captured_at': p.stat().st_mtime})
    return items
