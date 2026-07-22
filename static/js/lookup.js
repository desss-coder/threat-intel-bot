/* ===================================================
   Lookup Page JavaScript - IOC Analysis
   Designed & Developed by Desmond
   =================================================== */

let currentIocId = null;
let currentIocData = null;

function analyzeIOC() {
    const iocInput = document.getElementById('ioc-input').value.trim();
    if (!iocInput) {
        Swal.fire({ icon: 'warning', title: 'Enter an IOC', text: 'Please enter an IP, domain, URL, or hash to analyze.' });
        return;
    }

    // Show loading
    document.getElementById('loading-overlay').style.display = 'flex';
    document.getElementById('results-card').style.display = 'none';

    fetch('/lookup/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ioc: iocInput })
    })
    .then(r => r.json())
    .then(data => {
        document.getElementById('loading-overlay').style.display = 'none';
        if (data.success) {
            displayResults(data.ioc, data.notes);
            currentIocId = data.ioc.id;
            currentIocData = data.ioc;
        } else {
            Swal.fire({ icon: 'error', title: 'Analysis Failed', text: data.error });
        }
    })
    .catch(err => {
        document.getElementById('loading-overlay').style.display = 'none';
        Swal.fire({ icon: 'error', title: 'Connection Error', text: 'Failed to connect to the server.' });
    });
}

function analyzeMultiple() {
    const multiInput = document.getElementById('multi-ioc-input').value.trim();
    if (!multiInput) {
        Swal.fire({ icon: 'warning', title: 'Enter IOCs', text: 'Please enter multiple IOCs separated by commas.' });
        return;
    }

    document.getElementById('loading-overlay').style.display = 'flex';

    fetch('/lookup/multiple', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ iocs: multiInput })
    })
    .then(r => r.json())
    .then(data => {
        document.getElementById('loading-overlay').style.display = 'none';
        if (data.success) {
            const results = data.results;
            if (results.length > 0 && results[0].success) {
                displayResults(results[0].ioc, []);
                Swal.fire({
                    icon: 'success',
                    title: `Analyzed ${results.length} IOCs`,
                    html: `<div>${results.map(r => r.success ?
                        `<div style="padding:5px;">${r.ioc.ioc_value}: Score ${r.ioc.threat_score} (${r.ioc.risk_level})</div>`
                        : `<div style="padding:5px;color:#dc3545;">${r.ioc_value}: Failed</div>`
                    ).join('')}</div>`
                });
            }
        } else {
            Swal.fire({ icon: 'error', title: 'Error', text: data.error });
        }
    })
    .catch(err => {
        document.getElementById('loading-overlay').style.display = 'none';
        Swal.fire({ icon: 'error', title: 'Error' });
    });
}

function displayResults(ioc, notes) {
    document.getElementById('results-card').style.display = 'block';

    // Threat Score
    const score = ioc.threat_score;
    const scoreColor = getRiskColor(score);
    document.getElementById('score-value').textContent = score;
    document.getElementById('score-circle').style.backgroundColor = scoreColor;
    document.getElementById('risk-badge').textContent = ioc.risk_level;
    document.getElementById('risk-badge').style.backgroundColor = scoreColor;
    document.getElementById('ioc-type-badge').textContent = ioc.ioc_type.toUpperCase();
    document.getElementById('ioc-value-display').textContent = ioc.ioc_value;
    document.getElementById('score-bar').style.width = score + '%';
    document.getElementById('score-bar').style.backgroundColor = scoreColor;

    // VirusTotal
    document.getElementById('vt-malicious').textContent = ioc.vt_malicious;
    document.getElementById('vt-suspicious').textContent = ioc.vt_suspicious;
    document.getElementById('vt-harmless').textContent = ioc.vt_harmless;
    document.getElementById('vt-undetected').textContent = ioc.vt_undetected;
    document.getElementById('vt-detection-ratio').textContent = ioc.vt_detection_ratio;
    document.getElementById('vt-reputation').textContent = ioc.vt_reputation;
    document.getElementById('vt-isp').textContent = ioc.vt_isp || '-';
    document.getElementById('vt-country').textContent = ioc.vt_country || '-';
    document.getElementById('vt-asn').textContent = ioc.vt_asn || '-';
    document.getElementById('vt-categories').textContent = ioc.vt_categories || '-';
    document.getElementById('vt-tags').textContent = ioc.vt_tags || '-';
    document.getElementById('vt-last-analysis').textContent = ioc.vt_last_analysis || '-';
    document.getElementById('vt-response-time').textContent = ioc.vt_response_time + 's';

    // AbuseIPDB
    document.getElementById('abuse-confidence').textContent = ioc.abuse_confidence + '%';
    document.getElementById('abuse-total-reports').textContent = ioc.abuse_total_reports;
    document.getElementById('abuse-isp').textContent = ioc.abuse_isp || '-';
    document.getElementById('abuse-country').textContent = ioc.abuse_country || '-';
    document.getElementById('abuse-domain').textContent = ioc.abuse_domain || '-';
    document.getElementById('abuse-usage-type').textContent = ioc.abuse_usage_type || '-';
    document.getElementById('abuse-whitelisted').textContent = ioc.abuse_is_whitelisted ? 'Yes' : 'No';
    document.getElementById('abuse-last-reported').textContent = ioc.abuse_last_reported || '-';

    // Analyst Summary
    document.getElementById('analyst-summary').textContent = ioc.analyst_summary || 'No summary available.';

    // Recommendation
    document.getElementById('recommendation').innerHTML = `<span class="badge bg-${ioc.risk_level === 'Low' ? 'success' : ioc.risk_level === 'Medium' ? 'warning' : ioc.risk_level === 'High' ? 'orange' : 'danger'} fs-6">${ioc.recommendation}</span>`;

    // Notes
    displayNotes(notes);

    // Risk Gauge
    drawRiskGauge('lookup-gauge', score);
}

function displayNotes(notes) {
    const notesList = document.getElementById('notes-list');
    notesList.innerHTML = '';
    if (notes && notes.length > 0) {
        notes.forEach(note => {
            notesList.innerHTML += `
                <div class="note-item" style="padding:10px;background:rgba(30,30,50,0.5);border-radius:8px;margin-bottom:8px;">
                    <div>${note.content}</div>
                    <small class="text-muted">by Desmond | ${note.created_at ? note.created_at.split('T')[0] : ''}</small>
                </div>
            `;
        });
    }
}

function addNote() {
    if (!currentIocId) {
        Swal.fire({ icon: 'warning', title: 'No IOC', text: 'Analyze an IOC first before adding notes.' });
        return;
    }
    const content = document.getElementById('note-input').value.trim();
    if (!content) {
        Swal.fire({ icon: 'warning', title: 'Enter content' });
        return;
    }

    fetch('/notes/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ioc_id: currentIocId, content: content })
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            document.getElementById('note-input').value = '';
            fetch(`/notes/${currentIocId}`)
            .then(r => r.json())
            .then(notesData => {
                displayNotes(notesData.notes);
                Swal.fire({ icon: 'success', title: 'Note Added', timer: 1500 });
            });
        }
    });
}

function exportJSON() {
    if (!currentIocId) return;
    fetch(`/reports/generate/json/${currentIocId}`)
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            const blob = new Blob([data.content], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = data.filename; a.click();
        }
    });
}

function exportCSV() {
    if (!currentIocId) return;
    window.location.href = `/reports/generate/csv/${currentIocId}`;
}

function exportPDF() {
    if (!currentIocId) return;
    window.location.href = `/reports/generate/pdf/${currentIocId}`;
}
