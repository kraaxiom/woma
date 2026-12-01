# core/incident_dossier.py
"""
WOMA Incident Dossier — dossier de signalement prêt à déposer (CI-CERT /
plateforme de lutte contre la cybercriminalité)
=============================================================================
kra dossier <ip>   Compile un dossier de signalement technique pour une IP
                   attaquante : investigation passive (déjà réalisée par
                   core/domain_recon.py::IPInvestigator, jamais dupliquée),
                   preuves fournies par l'opérateur (logs Fail2ban/honeypot,
                   extraits applicatifs...) hachées SHA-256 avec horodatage
                   UTC de collecte — chaîne de custody — puis le document
                   final est signé Ed25519 par la MÊME clé que les rapports
                   d'audit HTML/PDF (core/report_signer.py), vérifiable via
                   la même commande `kra report-verify`.

⚠️ CE QUE CE MODULE N'EST PAS : il ne « désanonymise » jamais l'attaquant —
voir la note d'attribution déjà posée par IPInvestigator, reprise ici tel
quel. Ce dossier est une PIÈCE TECHNIQUE destinée à appuyer un signalement
officiel — pas un dépôt de plainte en lui-même, et surtout pas une preuve
d'identité. Seule une réquisition judiciaire auprès de l'hébergeur/FAI,
engagée par l'autorité compétente à qui ce dossier est remis, peut
légalement établir une identité réelle.

Deux fichiers produits par audit :
  dossier_<ip>_<horodatage>.json   Manifeste complet (preuves intégrales,
                                    jamais tronquées — la source de vérité)
  dossier_<ip>_<horodatage>.pdf    Version lisible/imprimable pour dépôt
Les deux sont signés indépendamment (mêmes garanties que les rapports d'audit).
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable,
)

from utils.logger import get_logger
from core.report_signer import ReportSigner
from core.domain_recon import IPInvestigator

# Taille max d'un extrait affiché dans le PDF (lisibilité) — le hash et le
# manifeste JSON couvrent TOUJOURS le contenu intégral, jamais tronqué.
_PDF_PREVIEW_CHARS = 4000


def hash_evidence(content: str) -> Dict:
    """Empreinte SHA-256 + horodatage UTC de collecte — chaîne de custody
    d'une pièce. Hache le contenu EXACT fourni par l'opérateur, intégral."""
    digest = hashlib.sha256(content.encode('utf-8')).hexdigest()
    return {'sha256': digest, 'collected_at_utc': datetime.now(timezone.utc).isoformat()}


class IncidentDossierBuilder:
    """`kra dossier <ip>` — compile un dossier de signalement signé, à partir
    de l'investigation IP existante + des preuves fournies par l'opérateur."""

    def __init__(self, config: Dict, logger=None):
        self.config = config
        self.logger = logger or get_logger().getChild('IncidentDossier')
        output_path = config.get('output', {}).get('path', 'output/reports')
        base_dir = Path(config.get('paths', {}).get('base', '.'))
        reports_dir = Path(output_path) if Path(output_path).is_absolute() else (base_dir / output_path)
        self.dossiers_dir = reports_dir.parent / 'dossiers'
        self.dossiers_dir.mkdir(parents=True, exist_ok=True)
        self.signer = ReportSigner(self.logger.getChild('signer'))
        self.styles = getSampleStyleSheet()
        self._add_styles()

    def _add_styles(self):
        self.styles.add(ParagraphStyle(
            name='DossierTitle', fontSize=22, leading=28, alignment=TA_CENTER,
            textColor=colors.HexColor('#7a1f1f'), spaceAfter=6, fontName='Helvetica-Bold',
        ))
        self.styles.add(ParagraphStyle(
            name='DossierSubtitle', fontSize=12, alignment=TA_CENTER,
            textColor=colors.HexColor('#555555'), spaceAfter=18,
        ))
        self.styles.add(ParagraphStyle(
            name='EvidenceLabel', fontSize=11, fontName='Helvetica-Bold',
            textColor=colors.HexColor('#1b1b1b'), spaceBefore=12, spaceAfter=4,
        ))
        self.styles.add(ParagraphStyle(
            name='EvidenceMeta', fontSize=8.5, textColor=colors.HexColor('#666666'), spaceAfter=4,
        ))
        self.styles.add(ParagraphStyle(
            name='EvidenceContent', fontSize=8, fontName='Courier',
            textColor=colors.HexColor('#111111'), backColor=colors.HexColor('#f5f5f5'),
            borderPadding=6, spaceAfter=10, leading=10,
        ))

    async def build(self, ip: str, evidences: List[Dict], reporter_note: str = '') -> Dict:
        """`evidences` : [{'label': str, 'content': str}] déjà saisies par l'opérateur."""
        self.logger.info(f"📁 Compilation du dossier de signalement pour {ip}...")

        # 1. Investigation IP — réutilise le module existant, jamais dupliqué
        investigation = await IPInvestigator(self.logger.getChild('ip')).investigate(ip)

        # 2. Hachage + horodatage de chaque preuve (chaîne de custody)
        hashed_evidences = []
        for ev in evidences:
            meta = hash_evidence(ev['content'])
            hashed_evidences.append({'label': ev['label'], 'content': ev['content'], **meta})

        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        safe_ip = ip.replace(':', '_').replace('.', '-')
        base_name = f"dossier_{safe_ip}_{ts}"

        # 3. Manifeste JSON — la SOURCE DE VÉRITÉ, contenu intégral jamais tronqué
        manifest = {
            'ip': ip,
            'generated_at_utc': datetime.now(timezone.utc).isoformat(),
            'woma_version': '1.0.0',
            'reporter_note': reporter_note,
            'investigation': investigation,
            'evidences': hashed_evidences,
            'attribution_disclaimer': investigation.get('attribution_note', ''),
        }
        json_path = self.dossiers_dir / f"{base_name}.json"
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2)

        # 4. PDF lisible/imprimable pour dépôt (extraits éventuellement tronqués
        #    à l'affichage — le JSON ci-dessus reste la référence intégrale)
        pdf_path = self.dossiers_dir / f"{base_name}.pdf"
        doc = SimpleDocTemplate(
            str(pdf_path), pagesize=A4,
            topMargin=2 * cm, bottomMargin=2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
            title=f"Dossier de signalement — {ip}",
        )
        story = self._build_story(ip, investigation, hashed_evidences, reporter_note)
        doc.build(story, onFirstPage=self._footer, onLaterPages=self._footer)
        self.logger.info(f"📄 Dossier PDF généré : {pdf_path}")

        # 5. Signature Ed25519 — MÊME clé, MÊME vérification que les rapports d'audit
        pdf_signature = None
        json_signature = None
        try:
            pdf_signature = self.signer.sign_file(str(pdf_path))
        except Exception as e:
            self.logger.warning(f"Signature du PDF échouée (dossier quand même généré) : {e}")
        try:
            json_signature = self.signer.sign_file(str(json_path))
        except Exception as e:
            self.logger.warning(f"Signature du JSON échouée : {e}")

        self.logger.info("[OK] Dossier de signalement compilé et signé")
        return {
            'ip': ip,
            'pdf_path': str(pdf_path),
            'json_path': str(json_path),
            'pdf_signature': pdf_signature,
            'json_signature': json_signature,
            'investigation_summary': {
                'org_name': investigation.get('rdap', {}).get('org_name') or investigation.get('rdap', {}).get('name'),
                'abuse_email': investigation.get('rdap', {}).get('abuse_email'),
                'asn': investigation.get('asn', {}).get('asn'),
                'as_name': investigation.get('asn', {}).get('as_name'),
            },
            'evidences_count': len(hashed_evidences),
        }

    def _footer(self, canvas, doc):
        canvas.saveState()
        canvas.setFont('Helvetica', 7.5)
        canvas.setFillColor(colors.HexColor('#999999'))
        canvas.drawString(2 * cm, 1.2 * cm,
                           f"WOMA — Dossier de signalement · Signé cryptographiquement (Ed25519) · Page {doc.page}")
        canvas.restoreState()

    def _build_story(self, ip: str, investigation: Dict, evidences: List[Dict], reporter_note: str) -> List:
        story = []
        now_str = datetime.now().strftime('%d/%m/%Y à %H:%M')

        story.append(Spacer(1, 2 * cm))
        story.append(Paragraph("Dossier de signalement d'incident", self.styles['DossierTitle']))
        story.append(Paragraph(f"IP source présumée : {ip}", self.styles['DossierSubtitle']))
        story.append(Paragraph(f"Compilé le {now_str} — WOMA v1.0.0", self.styles['DossierSubtitle']))
        story.append(HRFlowable(width="100%", color=colors.HexColor('#cccccc')))
        story.append(Spacer(1, 0.6 * cm))

        story.append(Paragraph(
            "Ce document est une pièce technique destinée à appuyer un signalement auprès du "
            "CI-CERT et/ou de la plateforme de lutte contre la cybercriminalité compétente. Il ne "
            "constitue pas en lui-même un dépôt de plainte, ni une preuve d'identité. "
            "L'identification de l'auteur réel nécessite une réquisition judiciaire auprès de "
            "l'hébergeur/FAI, que seule l'autorité compétente saisie de ce dossier peut engager.",
            self.styles['Normal'],
        ))
        story.append(Spacer(1, 0.5 * cm))

        if reporter_note:
            story.append(Paragraph("Contexte fourni par le déclarant", self.styles['Heading2']))
            story.append(Paragraph(self._escape(reporter_note), self.styles['Normal']))
            story.append(Spacer(1, 0.4 * cm))

        # ── Attribution technique ──
        story.append(Paragraph("1. Attribution technique (RDAP / ASN / réputation)", self.styles['Heading2']))
        rdap = investigation.get('rdap', {}) or {}
        asn = investigation.get('asn', {}) or {}
        rows = [["Champ", "Valeur"]]
        rows.append(["Organisation", rdap.get('org_name') or rdap.get('name') or 'Non disponible'])
        rows.append(["Pays (RDAP)", rdap.get('country') or 'Non disponible'])
        rows.append(["Contact abuse", rdap.get('abuse_email') or 'Non trouvé automatiquement'])
        rows.append(["ASN", (f"AS{asn.get('asn')} — {asn.get('as_name', '')}") if asn.get('asn') else 'Non disponible'])
        rows.append(["Reverse DNS", ', '.join(investigation.get('reverse_dns') or []) or 'Aucun'])
        listed = [n for n, v in (investigation.get('blocklists') or {}).items() if v]
        rows.append(["Listes noires publiques", ', '.join(listed) if listed else 'Aucune'])
        rows.append(["Nœud de sortie Tor connu", 'Oui' if investigation.get('tor_exit_node') else 'Non'])
        t = Table(rows, colWidths=[4.5 * cm, 10.5 * cm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#7a1f1f')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f7f7f7')]),
            ('TOPPADDING', (0, 0), (-1, -1), 6), ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
        ]))
        story.append(t)
        story.append(PageBreak())

        # ── Preuves ──
        story.append(Paragraph("2. Preuves techniques fournies (chaîne de custody)", self.styles['Heading2']))
        if not evidences:
            story.append(Paragraph("Aucune preuve jointe à ce dossier.", self.styles['Normal']))
        for i, ev in enumerate(evidences, 1):
            story.append(Paragraph(f"Pièce {i} — {self._escape(ev['label'])}", self.styles['EvidenceLabel']))
            story.append(Paragraph(
                f"SHA-256 (contenu intégral) : {ev['sha256']}<br/>"
                f"Horodatage de collecte (UTC) : {ev['collected_at_utc']}",
                self.styles['EvidenceMeta'],
            ))
            content = ev['content']
            truncated = len(content) > _PDF_PREVIEW_CHARS
            preview = content[:_PDF_PREVIEW_CHARS]
            story.append(Paragraph(
                self._escape(preview).replace('\n', '<br/>'),
                self.styles['EvidenceContent'],
            ))
            if truncated:
                story.append(Paragraph(
                    f"[Extrait tronqué pour l'affichage — {len(content)} caractères au total. "
                    f"Le hash SHA-256 ci-dessus couvre le contenu INTÉGRAL, voir le manifeste JSON joint.]",
                    self.styles['EvidenceMeta'],
                ))

        story.append(Spacer(1, 0.6 * cm))
        story.append(HRFlowable(width="100%", color=colors.HexColor('#cccccc')))
        story.append(Spacer(1, 0.4 * cm))
        note = investigation.get('attribution_note', '')
        if note:
            story.append(Paragraph("Rappel", self.styles['Heading2']))
            story.append(Paragraph(self._escape(note), self.styles['Normal']))

        return story

    @staticmethod
    def _escape(text: str) -> str:
        return str(text).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
