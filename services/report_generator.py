"""Report generator service for PDF, CSV, and JSON exports."""

import json
import csv
import os
from datetime import datetime
from io import StringIO


class ReportGenerator:
    """Generate reports in PDF, CSV, and JSON formats."""

    @staticmethod
    def generate_json(ioc_data, notes=None):
        """Generate a JSON report."""
        report = {
            'report_metadata': {
                'title': 'Threat Intelligence Enrichment Report',
                'prepared_by': 'Desmond',
                'date': datetime.utcnow().strftime('%Y-%m-%d'),
                'time': datetime.utcnow().strftime('%H:%M:%S UTC'),
                'version': '1.0'
            },
            'ioc_details': ioc_data,
            'analyst_notes': notes or []
        }
        return json.dumps(report, indent=2, default=str)

    @staticmethod
    def generate_csv(ioc_data):
        """Generate a CSV report."""
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow([
            'IOC Value', 'IOC Type', 'Threat Score', 'Risk Level',
            'VT Malicious', 'VT Suspicious', 'VT Harmless', 'VT Undetected',
            'VT Reputation', 'VT ASN', 'VT ISP', 'VT Country',
            'VT Detection Ratio', 'VT Last Analysis', 'VT Tags',
            'Abuse Confidence', 'Abuse ISP', 'Abuse Country', 'Abuse Domain',
            'Abuse Usage Type', 'Abuse Total Reports', 'Abuse Last Reported',
            'Abuse Whitelisted', 'Geo Latitude', 'Geo Longitude', 'Geo City',
            'Analyst Summary', 'Recommendation',
            'VT Response Time', 'Abuse Response Time', 'Date'
        ])

        if isinstance(ioc_data, list):
            for ioc in ioc_data:
                writer.writerow([
                    ioc.get('ioc_value', ''),
                    ioc.get('ioc_type', ''),
                    ioc.get('threat_score', 0),
                    ioc.get('risk_level', ''),
                    ioc.get('vt_malicious', 0),
                    ioc.get('vt_suspicious', 0),
                    ioc.get('vt_harmless', 0),
                    ioc.get('vt_undetected', 0),
                    ioc.get('vt_reputation', 0),
                    ioc.get('vt_asn', ''),
                    ioc.get('vt_isp', ''),
                    ioc.get('vt_country', ''),
                    ioc.get('vt_detection_ratio', ''),
                    ioc.get('vt_last_analysis', ''),
                    ioc.get('vt_tags', ''),
                    ioc.get('abuse_confidence', 0),
                    ioc.get('abuse_isp', ''),
                    ioc.get('abuse_country', ''),
                    ioc.get('abuse_domain', ''),
                    ioc.get('abuse_usage_type', ''),
                    ioc.get('abuse_total_reports', 0),
                    ioc.get('abuse_last_reported', ''),
                    ioc.get('abuse_is_whitelisted', False),
                    ioc.get('geo_latitude', 0.0),
                    ioc.get('geo_longitude', 0.0),
                    ioc.get('geo_city', ''),
                    ioc.get('analyst_summary', ''),
                    ioc.get('recommendation', ''),
                    ioc.get('vt_response_time', 0.0),
                    ioc.get('abuse_response_time', 0.0),
                    ioc.get('created_at', '')
                ])
        else:
            writer.writerow([
                ioc_data.get('ioc_value', ''),
                ioc_data.get('ioc_type', ''),
                ioc_data.get('threat_score', 0),
                ioc_data.get('risk_level', ''),
                ioc_data.get('vt_malicious', 0),
                ioc_data.get('vt_suspicious', 0),
                ioc_data.get('vt_harmless', 0),
                ioc_data.get('vt_undetected', 0),
                ioc_data.get('vt_reputation', 0),
                ioc_data.get('vt_asn', ''),
                ioc_data.get('vt_isp', ''),
                ioc_data.get('vt_country', ''),
                ioc_data.get('vt_detection_ratio', ''),
                ioc_data.get('vt_last_analysis', ''),
                ioc_data.get('vt_tags', ''),
                ioc_data.get('abuse_confidence', 0),
                ioc_data.get('abuse_isp', ''),
                ioc_data.get('abuse_country', ''),
                ioc_data.get('abuse_domain', ''),
                ioc_data.get('abuse_usage_type', ''),
                ioc_data.get('abuse_total_reports', 0),
                ioc_data.get('abuse_last_reported', ''),
                ioc_data.get('abuse_is_whitelisted', False),
                ioc_data.get('geo_latitude', 0.0),
                ioc_data.get('geo_longitude', 0.0),
                ioc_data.get('geo_city', ''),
                ioc_data.get('analyst_summary', ''),
                ioc_data.get('recommendation', ''),
                ioc_data.get('vt_response_time', 0.0),
                ioc_data.get('abuse_response_time', 0.0),
                ioc_data.get('created_at', '')
            ])

        return output.getvalue()

    @staticmethod
    def generate_pdf(ioc_data, notes=None):
        """Generate a professional PDF report using reportlab."""
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import inch
        from reportlab.lib.colors import HexColor, white, black
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
        from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY

        export_folder = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'static', 'exports')
        os.makedirs(export_folder, exist_ok=True)

        filename = f'threat_report_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.pdf'
        filepath = os.path.join(export_folder, filename)

        doc = SimpleDocTemplate(
            filepath,
            pagesize=A4,
            rightMargin=50,
            leftMargin=50,
            topMargin=50,
            bottomMargin=50
        )

        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(
            name='CoverTitle',
            fontSize=24,
            leading=30,
            alignment=TA_CENTER,
            textColor=HexColor('#1a1a2e'),
            spaceAfter=20,
            fontName='Helvetica-Bold'
        ))
        styles.add(ParagraphStyle(
            name='CoverSubtitle',
            fontSize=14,
            leading=18,
            alignment=TA_CENTER,
            textColor=HexColor('#16213e'),
            spaceAfter=10,
            fontName='Helvetica'
        ))
        styles.add(ParagraphStyle(
            name='SectionTitle',
            fontSize=16,
            leading=20,
            textColor=HexColor('#1a1a2e'),
            spaceBefore=20,
            spaceAfter=10,
            fontName='Helvetica-Bold'
        ))
        styles.add(ParagraphStyle(
            name='BodyText2',
            fontSize=10,
            leading=14,
            textColor=black,
            spaceAfter=8,
            fontName='Helvetica',
            alignment=TA_JUSTIFY
        ))

        elements = []

        # Cover page
        elements.append(Spacer(1, 2 * inch))
        elements.append(Paragraph('Threat Intelligence Enrichment Report', styles['CoverTitle']))
        elements.append(Spacer(1, 20))
        elements.append(Paragraph('Automated Threat Intelligence Enrichment Bot for Alert Triage', styles['CoverSubtitle']))
        elements.append(Spacer(1, 40))

        cover_data = [
            ['Prepared By', 'Desmond'],
            ['Date', datetime.utcnow().strftime('%Y-%m-%d')],
            ['Time', datetime.utcnow().strftime('%H:%M:%S UTC')],
            ['Version', '1.0'],
        ]
        cover_table = Table(cover_data, colWidths=[2 * inch, 3 * inch])
        cover_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), HexColor('#1a1a2e')),
            ('TEXTCOLOR', (0, 0), (0, -1), white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, HexColor('#cccccc')),
        ]))
        elements.append(cover_table)
        elements.append(PageBreak())

        # IOC Details section
        iocs = ioc_data if isinstance(ioc_data, list) else [ioc_data]

        for ioc in iocs:
            elements.append(Paragraph('IOC Analysis Details', styles['SectionTitle']))
            elements.append(Spacer(1, 10))

            # Risk badge
            score = ioc.get('threat_score', 0)
            risk = ioc.get('risk_level', '')
            risk_color = '#28a745' if risk == 'Low' else '#ffc107' if risk == 'Medium' else '#fd7e14' if risk == 'High' else '#dc3545'

            summary_text = ioc.get('analyst_summary', 'No summary available.')
            elements.append(Paragraph(f'<b>Risk Assessment:</b> <font color="{risk_color}">{risk} ({score}/100)</font>', styles['BodyText2']))
            elements.append(Spacer(1, 8))
            elements.append(Paragraph(f'<b>Analyst Summary:</b> {summary_text}', styles['BodyText2']))
            elements.append(Paragraph(f'<b>Recommendation:</b> {ioc.get("recommendation", "N/A")}', styles['BodyText2']))
            elements.append(Spacer(1, 15))

            # Details table
            detail_data = [
                ['IOC Value', ioc.get('ioc_value', '')],
                ['IOC Type', ioc.get('ioc_type', '')],
                ['Threat Score', f'{score}/100'],
                ['Risk Level', risk],
                ['', ''],
                ['VirusTotal - Malicious', str(ioc.get('vt_malicious', 0))],
                ['VirusTotal - Suspicious', str(ioc.get('vt_suspicious', 0))],
                ['VirusTotal - Harmless', str(ioc.get('vt_harmless', 0))],
                ['VirusTotal - Undetected', str(ioc.get('vt_undetected', 0))],
                ['VirusTotal - Reputation', str(ioc.get('vt_reputation', 0))],
                ['VirusTotal - Detection Ratio', ioc.get('vt_detection_ratio', '')],
                ['VirusTotal - ISP', ioc.get('vt_isp', '')],
                ['VirusTotal - Country', ioc.get('vt_country', '')],
                ['VirusTotal - ASN', ioc.get('vt_asn', '')],
                ['VirusTotal - Categories', ioc.get('vt_categories', '')],
                ['VirusTotal - Tags', ioc.get('vt_tags', '')],
                ['', ''],
                ['AbuseIPDB - Confidence', f'{ioc.get("abuse_confidence", 0)}%'],
                ['AbuseIPDB - ISP', ioc.get('abuse_isp', '')],
                ['AbuseIPDB - Country', ioc.get('abuse_country', '')],
                ['AbuseIPDB - Domain', ioc.get('abuse_domain', '')],
                ['AbuseIPDB - Usage Type', ioc.get('abuse_usage_type', '')],
                ['AbuseIPDB - Total Reports', str(ioc.get('abuse_total_reports', 0))],
                ['AbuseIPDB - Last Reported', ioc.get('abuse_last_reported', '')],
                ['AbuseIPDB - Whitelisted', str(ioc.get('abuse_is_whitelisted', False))],
                ['', ''],
                ['Geolocation - Latitude', str(ioc.get('geo_latitude', 0.0))],
                ['Geolocation - Longitude', str(ioc.get('geo_longitude', 0.0))],
                ['Geolocation - City', ioc.get('geo_city', '')],
                ['', ''],
                ['VT Response Time', f'{ioc.get("vt_response_time", 0.0)}s'],
                ['AbuseIPDB Response Time', f'{ioc.get("abuse_response_time", 0.0)}s'],
            ]

            detail_table = Table(detail_data, colWidths=[2.5 * inch, 4 * inch])
            detail_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), HexColor('#1a1a2e')),
                ('TEXTCOLOR', (0, 0), (0, -1), white),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#cccccc')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            elements.append(detail_table)
            elements.append(PageBreak())

        # Notes section
        if notes:
            elements.append(Paragraph('Analyst Notes', styles['SectionTitle']))
            for note in notes:
                note_data = [
                    ['Author', note.get('author', 'Desmond')],
                    ['Date', note.get('created_at', '')],
                    ['Content', note.get('content', '')],
                ]
                note_table = Table(note_data, colWidths=[1.5 * inch, 5 * inch])
                note_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), HexColor('#0f3460')),
                    ('TEXTCOLOR', (0, 0), (0, -1), white),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#cccccc')),
                ]))
                elements.append(note_table)
                elements.append(Spacer(1, 10))

        # Footer
        elements.append(Spacer(1, 30))
        elements.append(Paragraph('© 2026 Desmond. All Rights Reserved.', styles['CoverSubtitle']))
        elements.append(Paragraph('Prepared by Desmond - Automated Threat Intelligence Enrichment Bot', styles['CoverSubtitle']))

        doc.build(elements)
        return filename, filepath
