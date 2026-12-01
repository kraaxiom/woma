# core/pdf_reporter.py
"""
WOMA PDF Reporter — rapport PDF professionnel, signé et horodaté
===================================================================
Génère un rapport PDF structuré (page de garde, résumé exécutif, détail par
vulnérabilité classé par sévérité) à partir des mêmes données que le
rapport HTML existant (core/reporter.py), puis le signe immédiatement
(core/report_signer.py) : SHA-256 + signature Ed25519 + horodatage UTC.

Basé sur `reportlab` (pur Python, aucune dépendance système) plutôt que
`weasyprint` (nécessite les bibliothèques natives GTK/Pango/Cairo,
indisponibles par défaut sous Windows — testé et confirmé cassé sans elles).
Le HTML→PDF a été écarté pour cette raison : mieux vaut un PDF natif fiable
partout qu'une conversion HTML élégante mais qui échoue silencieusement sur
la moitié des postes Windows des opérateurs.
"""

from datetime import datetime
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
from core.i18n import t, normalize_lang
from core.compliance_mapping import map_finding
from core.confidence_score import score_finding, confidence_label

_SEVERITY_COLORS = {
    'critical': colors.HexColor('#c0392b'),
    'high': colors.HexColor('#e67e22'),
    'medium': colors.HexColor('#f1c40f'),
    'low': colors.HexColor('#3498db'),
    'info': colors.HexColor('#95a5a6'),
}
_SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']


def _normalize_severity(sev) -> str:
    s = str(sev or 'info').replace('Severity.', '').lower().strip()
    return s if s in _SEVERITY_COLORS else 'info'


class PDFReportGenerator:
    """Génère un rapport PDF signé/horodaté à partir des mêmes résultats que ReportGenerator."""

    def __init__(self, config: Dict):
        self.config = config
        self.logger = get_logger().getChild('PDFReportGenerator')
        output_path = config.get('output', {}).get('path', 'output/reports')
        base_dir = Path(config.get('paths', {}).get('base', '.'))
        self.reports_dir = (base_dir / output_path).resolve() if not Path(output_path).is_absolute() else Path(output_path).resolve()
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.signer = ReportSigner(self.logger.getChild('signer'))
        self.styles = getSampleStyleSheet()
        self._add_custom_styles()

    def _add_custom_styles(self):
        self.styles.add(ParagraphStyle(
            name='WOMATitle', fontSize=26, leading=32, alignment=TA_CENTER,
            textColor=colors.HexColor('#1b3a2b'), spaceAfter=6, fontName='Helvetica-Bold',
        ))
        self.styles.add(ParagraphStyle(
            name='WOMASubtitle', fontSize=13, alignment=TA_CENTER,
            textColor=colors.HexColor('#555555'), spaceAfter=24,
        ))
        self.styles.add(ParagraphStyle(
            name='FindingTitle', fontSize=12, fontName='Helvetica-Bold',
            textColor=colors.HexColor('#1b1b1b'), spaceBefore=10, spaceAfter=2,
        ))
        self.styles.add(ParagraphStyle(
            name='FindingBody', fontSize=9.5, leading=13,
            textColor=colors.HexColor('#333333'), spaceAfter=2,
        ))
        self.styles.add(ParagraphStyle(
            name='FooterNote', fontSize=7.5, textColor=colors.HexColor('#888888'),
        ))

    async def generate(self, results: Dict, lang: str = 'fr') -> str:
        """Génère le PDF, le signe, renvoie le chemin du PDF (le .sig.json est à côté)."""
        lang = normalize_lang(lang)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        target = str(results.get('target', 'unknown')).replace('http://', '').replace('https://', '').replace('/', '_')
        pdf_path = self.reports_dir / f"scan_{target}_{timestamp}.pdf"

        vulns = results.get('vulnerabilities', [])
        summary = results.get('summary') or self._compute_summary(vulns)

        doc = SimpleDocTemplate(
            str(pdf_path), pagesize=A4,
            topMargin=2 * cm, bottomMargin=2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
            title=f"{t('report_title', lang)} WOMA — {results.get('target', '')}",
        )
        story = self._build_story(results, vulns, summary, lang=lang)
        doc.build(story, onFirstPage=self._footer, onLaterPages=self._footer)

        self.logger.info(f"📄 Rapport PDF généré : {pdf_path}")
        try:
            self.signer.sign_file(str(pdf_path))
        except Exception as e:
            self.logger.warning(f"Signature du rapport PDF échouée (rapport quand même généré) : {e}")

        return str(pdf_path)

    @staticmethod
    def _compute_summary(vulns: List[Dict]) -> Dict:
        summary = {s: 0 for s in _SEVERITY_ORDER}
        for v in vulns:
            summary[_normalize_severity(v.get('severity', 'info'))] += 1
        return summary

    def _footer(self, canvas, doc):
        canvas.saveState()
        canvas.setFont('Helvetica', 7.5)
        canvas.setFillColor(colors.HexColor('#999999'))
        canvas.drawString(2 * cm, 1.2 * cm,
                           f"WOMA — Web OWASP Massive Auditor · Rapport signé cryptographiquement (Ed25519) · Page {doc.page}")
        canvas.restoreState()

    def _build_story(self, results: Dict, vulns: List[Dict], summary: Dict, lang: str = 'fr') -> List:
        lang = normalize_lang(lang)
        story = []
        target = str(results.get('target', 'N/A'))
        now_str = datetime.now().strftime('%d/%m/%Y à %H:%M')

        # ── Page de garde ──
        story.append(Spacer(1, 4 * cm))
        story.append(Paragraph(t('report_title', lang), self.styles['WOMATitle']))
        story.append(Paragraph(f"{t('target', lang)} : {target}", self.styles['WOMASubtitle']))
        story.append(Paragraph(f"{t('generated_on', lang)} {now_str} {t('generated_by', lang)}", self.styles['WOMASubtitle']))
        story.append(Spacer(1, 1 * cm))
        story.append(HRFlowable(width="100%", color=colors.HexColor('#cccccc')))
        story.append(Spacer(1, 1 * cm))

        # ── Résumé exécutif ──
        story.append(Paragraph(t('executive_summary', lang), self.styles['Heading1']))
        total = sum(summary.values())
        story.append(Paragraph(
            f"{total} {t('total_findings', lang)}", self.styles['FindingBody']))
        story.append(Spacer(1, 0.4 * cm))

        table_data = [[t('severity', lang), t('count', lang)]]
        for sev in _SEVERITY_ORDER:
            table_data.append([t(sev, lang), str(summary.get(sev, 0))])
        summary_table = Table(table_data, colWidths=[8 * cm, 4 * cm])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1b3a2b')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f7f7f7')]),
            ('TOPPADDING', (0, 0), (-1, -1), 6), ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        # Colorer la cellule "Nombre" selon la sévérité
        for i, sev in enumerate(_SEVERITY_ORDER, start=1):
            summary_table.setStyle(TableStyle([('TEXTCOLOR', (1, i), (1, i), _SEVERITY_COLORS[sev])]))
        story.append(summary_table)
        story.append(PageBreak())

        # ── Détail des constats, classés par sévérité ──
        story.append(Paragraph(t('findings_detail', lang), self.styles['Heading1']))
        story.append(Spacer(1, 0.3 * cm))

        sorted_vulns = sorted(vulns, key=lambda v: _SEVERITY_ORDER.index(_normalize_severity(v.get('severity'))))
        if not sorted_vulns:
            story.append(Paragraph(t('no_findings', lang), self.styles['FindingBody']))
        for v in sorted_vulns:
            story.extend(self._render_finding(v, lang))

        return story

    def _render_finding(self, v: Dict, lang: str = 'fr') -> List:
        lang = normalize_lang(lang)
        elements = []
        sev = _normalize_severity(v.get('severity'))
        name = v.get('name') or v.get('description') or 'Constat'
        color = _SEVERITY_COLORS[sev]

        badge = Table([[f" {t(sev, lang)} "]], colWidths=[2.6 * cm])
        badge.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, 0), color),
            ('TEXTCOLOR', (0, 0), (0, 0), colors.white),
            ('FONTNAME', (0, 0), (0, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (0, 0), 8),
            ('ALIGN', (0, 0), (0, 0), 'CENTER'),
            ('TOPPADDING', (0, 0), (0, 0), 3), ('BOTTOMPADDING', (0, 0), (0, 0), 3),
        ]))
        elements.append(badge)
        elements.append(Paragraph(self._escape(name), self.styles['FindingTitle']))
        elements.append(Paragraph(
            f"<b>{t('confidence', lang)} :</b> {self._escape(confidence_label(score_finding(v), lang))}",
            self.styles['FindingBody']))

        # Champs optionnels selon la provenance (module WSTG classique ou
        # finding credential-free type kra ssh-scan/panel-scan/service-scan)
        for label_key, key in (
            ('description', 'description'), ('url_target', 'url'),
            ('evidence', 'evidence'), ('solution', 'solution'),
            ('cvss', 'cvss'), ('wstg_reference', 'wstg_id'),
            ('manual_check', 'manual_check'),
        ):
            val = v.get(key)
            if val:
                elements.append(Paragraph(f"<b>{t(label_key, lang)} :</b> {self._escape(str(val))[:500]}", self.styles['FindingBody']))

        compliance = map_finding(v.get('category', ''), lang)
        if compliance:
            comp_bits = []
            if compliance.get('asvs'):
                comp_bits.append(f"OWASP ASVS: {compliance['asvs']}")
            if compliance.get('iso27001'):
                comp_bits.append(f"ISO 27001: {compliance['iso27001']}")
            if compliance.get('pci_dss'):
                comp_bits.append(f"PCI-DSS: {compliance['pci_dss']}")
            if comp_bits:
                elements.append(Paragraph(
                    f"<b>{t('compliance_mapping', lang)} :</b> {self._escape(' · '.join(comp_bits))}",
                    self.styles['FindingBody']))

        elements.append(Spacer(1, 0.3 * cm))
        elements.append(HRFlowable(width="100%", color=colors.HexColor('#eeeeee')))
        return elements

    @staticmethod
    def _escape(text: str) -> str:
        return (text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;'))
