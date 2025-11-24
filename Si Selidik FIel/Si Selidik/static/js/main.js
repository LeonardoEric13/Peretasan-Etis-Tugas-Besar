const fileInput = document.getElementById('file-input');
const uploadArea = document.getElementById('upload-area');
const resultContainer = document.getElementById('result-container');
const tabs = document.querySelectorAll('.tab-button');
const tabContents = document.querySelectorAll('.tab-content');

// --- EVENT LISTENERS ---
tabs.forEach(tab => {
    tab.addEventListener('click', () => {
        tabs.forEach(t => t.classList.remove('active'));
        tab.classList.add('active');
        tabContents.forEach(content => content.classList.remove('active'));
        document.getElementById(tab.dataset.tab).classList.add('active');
    });
});

uploadArea.addEventListener('dragover', e => { e.preventDefault(); uploadArea.classList.add('dragover'); });
uploadArea.addEventListener('dragleave', () => uploadArea.classList.remove('dragover'));
uploadArea.addEventListener('drop', e => {
    e.preventDefault();
    uploadArea.classList.remove('dragover');
    handleFile(e.dataTransfer.files[0]);
});

fileInput.addEventListener('change', e => handleFile(e.target.files[0]));
document.getElementById('reset-btn').addEventListener('click', resetUI);

// --- LOGIKA UTAMA ---
async function handleFile(file) {
    if (!file) return;
    
    uploadArea.hidden = true;
    document.getElementById('loading').hidden = false;
    
    const formData = new FormData();
    formData.append('file', file);

    try {
        const response = await fetch('/analyze', { method: 'POST', body: formData });
        if (!response.ok) throw new Error("Gagal menganalisis file.");
        const data = await response.json();
        renderResults(data);
        resultContainer.hidden = false;
    } catch (error) {
        console.error(error);
        alert("Terjadi kesalahan saat menghubungi server.");
        resetUI();
    } finally {
        document.getElementById('loading').hidden = true;
    }
}

function renderResults(data) {
    // 1. Info File
    document.getElementById('file-name').textContent = data.filename;
    document.getElementById('file-size').textContent = `${(data.filesize / 1024).toFixed(2)} KB`;

    // --- 1b. LOGIKA IKON FILE (UPDATED) ---
    const iconContainer = document.getElementById('file-icon-display');
    const ext = data.filename.split('.').pop().toLowerCase();
    
    // Cek apakah Python berhasil mengekstrak ikon asli?
    if (data.icon_b64) {
        // Tampilkan Ikon Asli dari .exe
        iconContainer.innerHTML = `<img src="data:image/x-icon;base64,${data.icon_b64}" style="width:100%; height:100%; object-fit:contain;">`;
    } else {
        // FALLBACK: Jika tidak ada icon (atau gagal ekstrak), pakai ikon default SVG
        let iconSvg = '';
        if (ext === 'exe') {
            iconSvg = `
            <svg class="file-icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                <rect x="4" y="4" width="16" height="16" rx="2" ry="2"></rect>
                <rect x="9" y="9" width="6" height="6"></rect>
                <line x1="9" y1="1" x2="9" y2="4"></line>
                <line x1="15" y1="1" x2="15" y2="4"></line>
                <line x1="9" y1="20" x2="9" y2="23"></line>
                <line x1="15" y1="20" x2="15" y2="23"></line>
                <line x1="20" y1="9" x2="23" y2="9"></line>
                <line x1="20" y1="14" x2="23" y2="14"></line>
            </svg>`;
        } else if (ext === 'dll') {
            iconSvg = `
            <svg class="file-icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" style="opacity:0.2; fill:currentColor"></path>
                <circle cx="12" cy="12" r="3"></circle>
                <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
            </svg>`;
        } else {
            iconSvg = `<svg class="file-icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"></path></svg>`;
        }
        iconContainer.innerHTML = iconSvg;
    }

    // 2. VirusTotal Summary
    const vtBox = document.getElementById('vt-summary');
    const vtText = document.getElementById('vt-summary-text');
    const malicious = data.vt_stats ? data.vt_stats.malicious : 0;
    vtBox.className = 'summary-box';

    if (!data.vt_stats) {
        vtText.innerHTML = "Hash tidak ditemukan";
    } else if (malicious === 0) {
        vtText.innerHTML = "<strong>(Aman)</strong>";
        vtBox.classList.add('status-safe');
    } else if (malicious <= 2) {
        vtText.innerHTML = `<strong>(Sedang)</strong> terdeteksi oleh <strong>${malicious}</strong> antivirus`;
        vtBox.classList.add('status-warning');
    } else {
        vtText.innerHTML = `<strong>(Berbahaya)</strong> terdeteksi oleh <strong>${malicious}</strong> antivirus`;
        vtBox.classList.add('status-danger');
    }

    // 3. Heuristic Summary
    const heurBox = document.getElementById('heuristic-summary');
    const score = data.risk_score;
    heurBox.className = 'summary-box';
    document.getElementById('heuristic-score').textContent = score;
    document.getElementById('heuristic-level').textContent = data.risk_level;

    if (score <= 15) heurBox.classList.add('status-safe');
    else if (score <= 40) heurBox.classList.add('status-warning');
    else heurBox.classList.add('status-danger');

    // 4. Tables
    const headersHtml = createTable(['Field', 'Value'], Object.entries(data.headers));
    document.getElementById('tab-headers').innerHTML = `<h3>File Headers</h3>${headersHtml}`;
    const sectionsRows = data.sections.map(s => [s.name, s.virtual_size, s.raw_size, s.entropy]);
    document.getElementById('tab-sections').innerHTML = createTable(['Name', 'Virtual Size', 'Raw Size', 'Entropy'], sectionsRows);

    // 5. Imports
    let importsHtml = '';
    data.imports.forEach(imp => {
        importsHtml += `<h4>${imp.name}</h4><div style="max-height:200px; overflow-y:auto; background:#f8fafc; padding:10px; border-radius:8px;">${imp.functions.join('<br>')}</div>`;
    });
    document.getElementById('tab-imports').innerHTML = importsHtml || "<p>Tidak ada import ditemukan.</p>";

    // 6. Ancaman
    const threatsContainer = document.getElementById('tab-threats');
    if (data.findings.length > 0) {
        let tableHtml = `<table><thead><tr><th>Level</th><th>Judul</th><th>Deskripsi</th></tr></thead><tbody>`;
        data.findings.forEach((f, index) => {
            let badgeClass = 'badge-low';
            if (f.severity === 'Medium') badgeClass = 'badge-medium';
            if (f.severity === 'High') badgeClass = 'badge-high';

            tableHtml += `
            <tr class="accordion-row" onclick="toggleRow(${index})">
                <td><span class="badge ${badgeClass}">${f.severity}</span></td>
                <td>${f.title}</td>
                <td>${f.description} <span class="arrow-icon" id="arrow-${index}">▼</span></td>
            </tr>
            <tr class="accordion-details" id="detail-${index}">
                <td colspan="3">
                    <div class="detail-content">
                        <p><strong>Kenapa Berbahaya?</strong><br>${f.explanation}</p>
                        <p style="margin-top:10px;"><strong>Analisis Level:</strong><br>${f.reasoning}</p>
                    </div>
                </td>
            </tr>`;
        });
        tableHtml += `</tbody></table>`;
        threatsContainer.innerHTML = `<h3>Temuan Heuristik</h3>${tableHtml}`;
    } else {
        threatsContainer.innerHTML = "<h3>Temuan Heuristik</h3><p>Tidak ada indikator mencurigakan dari analisis statis.</p>";
    }

    // 7. ML
    document.getElementById('tab-ml').innerHTML = `<pre>${JSON.stringify(data.ml_features, null, 2)}</pre>`;
}

window.toggleRow = function(index) {
    const detailRow = document.getElementById(`detail-${index}`);
    const arrow = document.getElementById(`arrow-${index}`);
    const mainRow = arrow.closest('tr');

    if (detailRow.classList.contains('show')) {
        detailRow.classList.remove('show');
        mainRow.classList.remove('active');
    } else {
        detailRow.classList.add('show');
        mainRow.classList.add('active');
    }
};

function createTable(headers, rows) {
    let table = '<table><thead><tr>';
    headers.forEach(h => table += `<th>${h}</th>`);
    table += '</tr></thead><tbody>';
    rows.forEach(row => {
        table += '<tr>';
        row.forEach(cell => table += `<td>${cell}</td>`);
        table += '</tr>';
    });
    table += '</tbody></table>';
    return table;
}

function resetUI() {
    uploadArea.hidden = false;
    resultContainer.hidden = true;
    fileInput.value = '';
}