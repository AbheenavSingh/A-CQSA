const API_URL = "http://localhost:8000";
let currentTab = 'snippet';
let currentResults = null;
let currentAuditId = null;
let severityChart = null;

// ─── Health Check ──────────────────────────────────────────
async function checkHealth() {
    const statusDot = document.querySelector('#api-status .dot');
    const statusText = document.querySelector('#api-status .text');
    const badge = document.getElementById('api-status');
    try {
        const response = await fetch(`${API_URL}/health`);
        if (response.ok) {
            statusText.textContent = "System Online";
            statusDot.style.color = "#34d399";
            badge.classList.remove('error');
        } else { setOffline(); }
    } catch (e) { setOffline(); }
    function setOffline() {
        statusText.textContent = "Backend Offline";
        statusDot.style.color = "#ef4444";
        badge.classList.add('error');
    }
}

// ─── Tab Switching ─────────────────────────────────────────
function switchTab(tab) {
    currentTab = tab;
    document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
    document.querySelector(`button[onclick="switchTab('${tab}')"]`).classList.add('active');
    document.getElementById('snippet-input').classList.toggle('hidden', tab !== 'snippet');
    document.getElementById('repo-input').classList.toggle('hidden', tab !== 'repo');
}

// ─── Character Count + Auto-detect trigger ─────────────────
document.getElementById('code-editor').addEventListener('input', function (e) {
    document.getElementById('char-count').textContent = e.target.value.length + " chars";
});

// ─── Language Auto-Detect ──────────────────────────────────
let detectTimer = null;
async function autoDetectLanguage() {
    clearTimeout(detectTimer);
    detectTimer = setTimeout(async () => {
        const code = document.getElementById('code-editor').value;
        if (code.length < 20) return;
        try {
            const res = await fetch(`${API_URL}/detect-language`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ code })
            });
            const data = await res.json();
            if (data.confidence > 0) {
                document.getElementById('language-select').value = data.language;
                const badge = document.getElementById('auto-detect-badge');
                badge.textContent = `✨ Auto-detected: ${data.language}`;
                badge.classList.remove('hidden');
                setTimeout(() => badge.classList.add('hidden'), 3000);
            }
        } catch (_) { }
    }, 600);
}

// ─── Progress Bar Helpers ──────────────────────────────────
function updateProgress(pct, step) {
    document.getElementById('loading-text').textContent = step;
    document.getElementById('progress-pct').textContent = pct + '%';
    document.getElementById('progress-bar-fill').style.width = pct + '%';
}

// ─── Main Scan (WebSocket) ─────────────────────────────────
function startScan() {
    const code = document.getElementById('code-editor').value;
    const repoUrl = document.getElementById('repo-url').value;
    const language = document.getElementById('language-select').value;
    const useAI = document.getElementById('ai-toggle').checked;

    if (currentTab === 'snippet' && !code.trim()) return alert("Please enter some code.");
    if (currentTab === 'repo' && !repoUrl.trim()) return alert("Please enter a repository URL.");

    // For repo scans fall back to REST (WebSocket only for snippets)
    if (currentTab === 'repo') {
        startRestScan(null, repoUrl, language, useAI);
        return;
    }

    const outputSection = document.getElementById('output-section');
    const loader = document.getElementById('loader');
    const resultsContainer = document.getElementById('results-container');

    outputSection.classList.remove('hidden');
    loader.classList.remove('hidden');
    resultsContainer.classList.add('hidden');
    updateProgress(5, 'Connecting to scanner...');

    const ws = new WebSocket(`ws://localhost:8000/ws/scan`);

    ws.onopen = () => {
        ws.send(JSON.stringify({ code_snippet: code, language, include_explanation: useAI }));
    };

    ws.onmessage = (event) => {
        const msg = JSON.parse(event.data);
        if (msg.event === 'progress') {
            updateProgress(msg.pct, msg.step);
        } else if (msg.event === 'complete') {
            updateProgress(100, 'Done!');
            setTimeout(() => {
                loader.classList.add('hidden');
                resultsContainer.classList.remove('hidden');
                renderResults(msg);
                resultsContainer.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }, 400);
            ws.close();
        } else if (msg.event === 'error') {
            loader.classList.add('hidden');
            alert("Scan Error: " + msg.message);
            ws.close();
        }
    };

    ws.onerror = () => {
        // Fallback to REST if WebSocket fails
        ws.close();
        startRestScan(code, null, language, useAI);
    };
}

// ─── REST Fallback / Repo Scan ────────────────────────────
async function startRestScan(code, repoUrl, language, useAI) {
    const outputSection = document.getElementById('output-section');
    const loader = document.getElementById('loader');
    const resultsContainer = document.getElementById('results-container');
    outputSection.classList.remove('hidden');
    loader.classList.remove('hidden');
    resultsContainer.classList.add('hidden');
    updateProgress(10, repoUrl ? 'Cloning repository...' : 'Starting scan...');

    try {
        const payload = { scan_type: 'all', language, include_explanation: useAI };
        if (code) payload.code_snippet = code;
        if (repoUrl) payload.repo_url = repoUrl;

        updateProgress(40, 'Running scanners...');
        const response = await fetch(`${API_URL}/scan`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (useAI) updateProgress(80, 'Consulting Gemini AI...');
        const data = await response.json();

        loader.classList.add('hidden');
        resultsContainer.classList.remove('hidden');
        renderResults(data);
        resultsContainer.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (error) {
        loader.classList.add('hidden');
        alert("Scan Failed: " + error.message);
    }
}

// ─── Performance Compare ──────────────────────────────────
async function runCompare() {
    const code = document.getElementById('code-editor').value;
    const language = document.getElementById('language-select').value;
    if (!code.trim()) return alert("Paste some code in the editor first, then click Compare.");

    toggleCompare();
    const content = document.getElementById('compare-content');
    content.innerHTML = `<div class="compare-loading"><div class="spinner"></div><p>Running Tools-only scan, then AI-enhanced scan...</p></div>`;

    try {
        const res = await fetch(`${API_URL}/compare`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ code_snippet: code, language, include_explanation: true })
        });
        const data = await res.json();
        renderCompare(data);
    } catch (e) {
        content.innerHTML = `<p style="color:#ef4444">Error running comparison: ${e.message}</p>`;
    }
}

function renderCompare(data) {
    const t = data.tools_only;
    const a = data.tools_plus_ai;
    document.getElementById('compare-content').innerHTML = `
        <div class="compare-grid">
            <div class="compare-col tools-col">
                <h3><i class="fa-solid fa-wrench"></i> Tools Only</h3>
                <div class="compare-stat"><span>Issues Found</span><strong>${t.issues_found}</strong></div>
                <div class="compare-stat"><span>Security Score</span><strong>${t.security_score}/100</strong></div>
                <div class="compare-stat"><span>Scan Time</span><strong>${t.scan_time_seconds}s</strong></div>
                <div class="compare-note">Static pattern matching only. Fast but no context.</div>
            </div>
            <div class="compare-col ai-col">
                <h3><i class="fa-solid fa-robot"></i> Tools + AI</h3>
                <div class="compare-stat"><span>Issues Found</span><strong>${a.issues_found}</strong></div>
                <div class="compare-stat"><span>AI Vulnerability Mentions</span><strong>${a.ai_mentions}</strong></div>
                <div class="compare-stat"><span>Security Score</span><strong>${a.security_score}/100</strong></div>
                <div class="compare-stat"><span>AI Analysis Time</span><strong>${a.ai_time_seconds}s</strong></div>
                <div class="compare-stat"><span>Total Time</span><strong>${a.total_time_seconds}s</strong></div>
                <div class="compare-note">Deep contextual reasoning + secure code suggestions.</div>
            </div>
        </div>
        <div class="compare-verdict"><i class="fa-solid fa-lightbulb"></i> ${data.verdict}</div>
        ${a.llm_explanation ? `<div class="compare-ai-block"><h4>AI Explanation</h4><div class="markdown-body">${marked.parse(a.llm_explanation)}</div></div>` : ''}
    `;
}

function toggleCompare() {
    document.getElementById('compare-modal').classList.toggle('hidden');
}



// ─── Render Results ────────────────────────────────────────
function renderResults(data) {
    currentResults = data;
    let counts = { high: 0, medium: 0, low: 0 };
    const issuesList = document.getElementById('issues-list');
    issuesList.innerHTML = '';

    const results = typeof data.results === 'string' ? JSON.parse(data.results) : data.results;

    results.forEach(toolResult => {
        const issues = typeof toolResult.issues === 'string' ? JSON.parse(toolResult.issues) : toolResult.issues;
        issues.forEach(issue => {
            const severity = normalizeSeverity(issue.issue_severity || issue.extra?.severity || 'LOW');
            counts[severity.toLowerCase()]++;
            issuesList.appendChild(createIssueCard(issue, toolResult.tool, severity));
        });
    });

    document.getElementById('count-high').textContent = counts.high;
    document.getElementById('count-medium').textContent = counts.medium;
    document.getElementById('count-low').textContent = counts.low;

    // Security Score Gauge
    const score = data.security_score || 0;
    const gaugeEl = document.getElementById('score-gauge');
    const scoreVal = document.getElementById('score-value');
    scoreVal.textContent = score;
    const pct = score / 100;
    const color = score >= 80 ? '#34d399' : score >= 50 ? '#f59e0b' : '#ef4444';
    gaugeEl.style.background = `conic-gradient(${color} ${pct * 360}deg, #1e293b ${pct * 360}deg)`;

    // Severity Chart
    renderSeverityChart(counts);

    // File Risk Map
    renderFileRiskMap(data.file_risk_map);

    // AI Explanation
    const aiContent = document.getElementById('ai-content');
    if (data.llm_explanation) {
        aiContent.innerHTML = marked.parse(data.llm_explanation);
    } else {
        aiContent.innerHTML = "<p>AI Audit was disabled or returned no results.</p>";
    }

    // ═══ INNOVATION: Render dashboard panels ═══
    renderOwaspRadar(results);
    renderTopRiskyFiles(results);
    renderTopUrgentIssues(results);
    loadTrendChart();
    loadFPStats();
}

// ─── Chart.js Donut ────────────────────────────────────────
function renderSeverityChart(counts) {
    const ctx = document.getElementById('severity-chart').getContext('2d');
    if (severityChart) severityChart.destroy();

    severityChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['High', 'Medium', 'Low/Info'],
            datasets: [{
                data: [counts.high, counts.medium, counts.low],
                backgroundColor: ['#ef4444', '#f59e0b', '#3b82f6'],
                borderColor: '#0f172a',
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'bottom', labels: { color: '#94a3b8', font: { family: 'Outfit' } } }
            }
        }
    });
}

// ─── History ───────────────────────────────────────────────
async function toggleHistory() {
    const modal = document.getElementById('history-modal');
    modal.classList.toggle('hidden');
    if (!modal.classList.contains('hidden')) loadHistory();
}

async function loadHistory() {
    const list = document.getElementById('history-list');
    list.innerHTML = `<div class="loader">Loading...</div>`;
    try {
        const response = await fetch(`${API_URL}/history`);
        const history = await response.json();
        list.innerHTML = '';
        if (!history.length) { list.innerHTML = '<p class="hint">No audit history found.</p>'; return; }

        history.forEach(item => {
            const div = document.createElement('div');
            div.className = 'history-item';
            div.onclick = () => {
                renderResults({ results: item.scan_results, llm_explanation: item.llm_explanation, security_score: item.security_score });
                currentAuditId = item.id;
                toggleHistory();
                document.getElementById('output-section').classList.remove('hidden');
                document.getElementById('results-container').classList.remove('hidden');
            };
            const date = new Date(item.timestamp).toLocaleString();
            div.innerHTML = `
                <div class="history-info">
                    <h4>${item.target}</h4>
                    <p>${item.language.toUpperCase()} &bull; Score: ${item.security_score || 0} &bull; ${date}</p>
                </div>
                <div class="severity-tag ${item.severity_score}">${item.severity_score}</div>
            `;
            list.appendChild(div);
        });
    } catch (e) { list.innerHTML = '<p class="error">Failed to load history.</p>'; }
}

// ─── AI Chat ───────────────────────────────────────────────
function toggleChat() {
    document.getElementById('chat-modal').classList.toggle('hidden');
}

async function sendChat() {
    const input = document.getElementById('chat-input');
    const msg = input.value.trim();
    if (!msg) return;

    const container = document.getElementById('chat-messages');
    container.innerHTML += `<div class="chat-bubble user">${msg}</div>`;
    input.value = '';
    container.innerHTML += `<div class="chat-bubble ai typing">Thinking...</div>`;
    container.scrollTop = container.scrollHeight;

    try {
        const code = document.getElementById('code-editor').value || null;
        const lang = document.getElementById('language-select').value;
        const response = await fetch(`${API_URL}/chat`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ message: msg, code_context: code, language: lang })
        });
        const data = await response.json();

        // Remove typing indicator
        const typingEl = container.querySelector('.typing');
        if (typingEl) typingEl.remove();

        // Check for rate limit or API errors in the reply
        const reply = data.reply || '';
        if (reply.includes('quota') || reply.includes('429') || reply.includes('Resource has been exhausted')) {
            container.innerHTML += `<div class="chat-bubble ai"><strong>⏳ Rate Limit Reached</strong><br>The Gemini API quota has been temporarily exceeded. Please wait a moment and try again.</div>`;
        } else if (reply.startsWith('AI Assistant Error:')) {
            container.innerHTML += `<div class="chat-bubble ai"><strong>⚠️ AI Service Issue</strong><br>The AI service encountered an error. Please try again in a few seconds.</div>`;
        } else {
            container.innerHTML += `<div class="chat-bubble ai">${marked.parse(reply)}</div>`;
        }
    } catch (e) {
        const typingEl = container.querySelector('.typing');
        if (typingEl) typingEl.remove();
        container.innerHTML += `<div class="chat-bubble ai"><strong>🔌 Connection Failed</strong><br>Could not reach the backend. Make sure the server is running.</div>`;
    }
    container.scrollTop = container.scrollHeight;
}

// ─── Export ─────────────────────────────────────────────────
function downloadReport(format) {
    if (format === 'json' && currentResults) {
        const blob = new Blob([JSON.stringify(currentResults, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `CQSA_Report_${Date.now()}.json`;
        document.body.appendChild(a); a.click(); document.body.removeChild(a);
    } else if (format === 'html' && currentAuditId) {
        window.open(`${API_URL}/report/${currentAuditId}?format=html`, '_blank');
    } else if (format === 'html') {
        alert("Run a scan first, then the HTML report will be available from History.");
    }
}

// ─── Utilities ─────────────────────────────────────────────
function normalizeSeverity(level) {
    if (!level) return 'LOW';
    const u = level.toUpperCase();
    if (['HIGH', 'CRITICAL', 'ERROR'].includes(u)) return 'HIGH';
    if (['MEDIUM', 'WARNING'].includes(u)) return 'MEDIUM';
    return 'LOW';
}

function createIssueCard(issue, tool, severity) {
    const div = document.createElement('div');
    div.className = `issue-item ${severity.toLowerCase()}`;
    let title = "Security Issue", desc = "No description", line = "N/A", code_snippet = "";

    if (tool === 'bandit') {
        title = (issue.test_id || '') + ": " + (issue.test_name || '');
        desc = issue.issue_text || '';
        line = issue.line_number;
        code_snippet = issue.code || '';
    } else if (tool === 'semgrep') {
        title = issue.check_id || 'Semgrep Issue';
        desc = issue.extra?.message || issue.message || '';
        line = issue.start?.line;
        code_snippet = issue.extra?.lines || '';
    }

    // Store issue data for auto-fix
    const issueData = encodeURIComponent(JSON.stringify({
        title, description: desc, severity, tool, line,
        test_id: issue.test_id || issue.check_id || '',
        issue_text: desc
    }));

    div.innerHTML = `
        <div class="issue-header">
            <span class="issue-title"><i class="fa-solid fa-triangle-exclamation"></i> ${title}</span>
            <div class="issue-badges">
                <span class="confidence-badge">${severity}</span>
                <span class="issue-tool">${tool}</span>
            </div>
        </div>
        <p class="issue-desc">${desc} (Line: ${line})</p>
        ${code_snippet ? `<pre class="issue-code">${String(code_snippet).trim()}</pre>` : ''}
        <div class="issue-actions">
            <button class="fix-btn" onclick="requestFix('${issueData}')">
                <i class="fa-solid fa-wand-magic-sparkles"></i> Auto-Fix
            </button>
        </div>
    `;
    return div;
}

// ─── File Risk Map ─────────────────────────────────────────
function renderFileRiskMap(fileRiskMap) {
    const section = document.getElementById('file-risk-section');
    const tree = document.getElementById('file-risk-tree');

    if (!fileRiskMap || fileRiskMap.length === 0) {
        section.classList.add('hidden');
        return;
    }

    section.classList.remove('hidden');
    tree.innerHTML = '';

    // Build folder structure
    const folders = {};
    fileRiskMap.forEach(file => {
        const parts = file.path.replace(/\\/g, '/').split('/');
        const fileName = parts.pop();
        const folder = parts.join('/') || '.';
        if (!folders[folder]) folders[folder] = [];
        folders[folder].push({ name: fileName, ...file });
    });

    for (const [folder, files] of Object.entries(folders)) {
        // Folder header
        const folderDiv = document.createElement('div');
        folderDiv.className = 'risk-folder';
        folderDiv.innerHTML = `<div class="risk-folder-name"><i class="fa-solid fa-folder"></i> ${folder}/</div>`;

        // Files
        files.forEach(file => {
            const sevClass = file.severity.toLowerCase();
            const icon = file.severity === 'HIGH' ? 'fa-circle-xmark' :
                file.severity === 'MEDIUM' ? 'fa-circle-exclamation' : 'fa-circle-check';
            const sevColor = file.severity === 'HIGH' ? '#ef4444' :
                file.severity === 'MEDIUM' ? '#f59e0b' : '#3b82f6';

            const fileDiv = document.createElement('div');
            fileDiv.className = `risk-file ${sevClass}`;
            fileDiv.innerHTML = `
                <div class="risk-file-header">
                    <span><i class="fa-solid fa-file-code"></i> ${file.name}</span>
                    <span class="risk-badge" style="background:${sevColor}">${file.issue_count} issue${file.issue_count > 1 ? 's' : ''} &bull; ${file.severity}</span>
                </div>
                ${file.issues.length > 0 ? `<ul class="risk-issues">${file.issues.map(i => `<li>${i}</li>`).join('')}</ul>` : ''}
            `;
            folderDiv.appendChild(fileDiv);
        });

        tree.appendChild(folderDiv);
    }
}

// ─── Chat Suggested Questions ──────────────────────────────
function askSuggested(question) {
    document.getElementById('chat-input').value = question;
    sendChat();
}

// ─── History ───────────────────────────────────────────────
function toggleHistory() {
    const modal = document.getElementById('history-modal');
    modal.classList.toggle('hidden');
    if (!modal.classList.contains('hidden')) loadHistory();
}

async function loadHistory() {
    const list = document.getElementById('history-list');
    list.innerHTML = '<p style="color:var(--text-muted);padding:1rem">Loading...</p>';
    try {
        const res = await fetch(`${API_URL}/history`);
        const records = await res.json();
        if (!records.length) {
            list.innerHTML = '<p style="color:var(--text-muted);padding:1rem">No audit history yet.</p>';
            return;
        }
        list.innerHTML = records.map(r => {
            const color = r.severity_score === 'HIGH' ? '#ef4444' : r.severity_score === 'MEDIUM' ? '#f59e0b' : '#3b82f6';
            const scoreColor = (r.security_score || 0) >= 80 ? '#34d399' : (r.security_score || 0) >= 50 ? '#f59e0b' : '#ef4444';
            return `<div class="history-item" id="hist-${r.id}">
                <div class="history-item-header">
                    <div>
                        <strong>${r.target || 'Code Snippet'}</strong>
                        <span class="lang-badge">${r.language}</span>
                    </div>
                    <div style="display:flex;align-items:center;gap:0.75rem">
                        <span style="color:${scoreColor};font-weight:700">${r.security_score || 'N/A'}/100</span>
                        <span style="color:${color};font-size:0.75rem;font-weight:600">${r.severity_score}</span>
                        <span style="color:var(--text-muted);font-size:0.75rem">${r.timestamp?.split('.')[0] || ''}</span>
                        <button class="delete-btn" onclick="deleteRecord(${r.id})" title="Delete">
                            <i class="fa-solid fa-trash"></i>
                        </button>
                    </div>
                </div>
            </div>`;
        }).join('');
    } catch (e) {
        list.innerHTML = `<p style="color:#ef4444;padding:1rem">Error loading history: ${e.message}</p>`;
    }
}

async function deleteRecord(id) {
    if (!confirm('Delete this audit record?')) return;
    try {
        const res = await fetch(`${API_URL}/history/${id}`, { method: 'DELETE' });
        if (res.ok) {
            document.getElementById(`hist-${id}`)?.remove();
        } else {
            alert('Failed to delete record.');
        }
    } catch (e) {
        alert('Error: ' + e.message);
    }
}

// ─── Chat Toggle ───────────────────────────────────────────
function toggleChat() {
    document.getElementById('chat-modal').classList.toggle('hidden');
}

// ─── Init ──────────────────────────────────────────────────
checkHealth();
setInterval(checkHealth, 30000);

// ═══════════════════════════════════════════════════════════
// ═══ INNOVATION FEATURES ═══════════════════════════════════
// ═══════════════════════════════════════════════════════════

let owaspChart = null;
let trendChart = null;

// ─── OWASP Top 10 Radar Chart ──────────────────────────────
function renderOwaspRadar(results) {
    const allIssues = [];
    results.forEach(r => {
        const issues = typeof r.issues === 'string' ? JSON.parse(r.issues) : r.issues;
        allIssues.push(...issues);
    });

    // Client-side OWASP mapping
    const owaspMap = {
        "A01": { name: "Broken Access", keywords: ["access", "auth", "permission", "csrf"] },
        "A02": { name: "Crypto Failures", keywords: ["crypto", "hash", "md5", "sha1", "secret", "password", "hardcoded"] },
        "A03": { name: "Injection", keywords: ["sql", "injection", "exec", "eval", "command", "subprocess", "shell"] },
        "A04": { name: "Insecure Design", keywords: ["design", "logic"] },
        "A05": { name: "Misconfig", keywords: ["config", "debug", "default", "cors"] },
        "A06": { name: "Vuln Components", keywords: ["dependency", "version"] },
        "A07": { name: "Auth Failures", keywords: ["login", "session", "token", "jwt"] },
        "A08": { name: "Integrity", keywords: ["deserial", "pickle", "yaml"] },
        "A09": { name: "Logging", keywords: ["log", "monitor", "audit"] },
        "A10": { name: "SSRF", keywords: ["request", "url", "ssrf", "redirect"] },
    };

    const counts = {};
    for (const [k, v] of Object.entries(owaspMap)) counts[k] = 0;

    allIssues.forEach(issue => {
        const text = [
            issue.issue_text || '', issue.test_name || '', issue.check_id || '',
            (issue.extra?.message || ''), (issue.rule_id || '')
        ].join(' ').toLowerCase();
        for (const [cat, info] of Object.entries(owaspMap)) {
            if (info.keywords.some(kw => text.includes(kw))) { counts[cat]++; break; }
        }
    });

    const labels = Object.values(owaspMap).map(v => v.name);
    const data = Object.values(counts);

    const ctx = document.getElementById('owasp-radar').getContext('2d');
    if (owaspChart) owaspChart.destroy();

    owaspChart = new Chart(ctx, {
        type: 'radar',
        data: {
            labels,
            datasets: [{
                label: 'Findings',
                data,
                backgroundColor: 'rgba(99, 102, 241, 0.2)',
                borderColor: 'rgba(99, 102, 241, 0.8)',
                pointBackgroundColor: '#6366f1',
                borderWidth: 2,
            }]
        },
        options: {
            responsive: true,
            scales: {
                r: {
                    beginAtZero: true,
                    grid: { color: 'rgba(255,255,255,0.05)' },
                    angleLines: { color: 'rgba(255,255,255,0.08)' },
                    pointLabels: { color: '#94a3b8', font: { size: 10 } },
                    ticks: { display: false, stepSize: 1 },
                }
            },
            plugins: { legend: { display: false } }
        }
    });
}

// ─── Top Risky Files ───────────────────────────────────────
function renderTopRiskyFiles(results) {
    const el = document.getElementById('top-risky-files');
    const allIssues = [];
    results.forEach(r => {
        const issues = typeof r.issues === 'string' ? JSON.parse(r.issues) : r.issues;
        issues.forEach(i => { i._tool = r.tool; allIssues.push(i); });
    });

    const fileMap = {};
    allIssues.forEach(i => {
        const fp = i.filename || i.path || 'snippet';
        if (!fileMap[fp]) fileMap[fp] = { count: 0, risk: 0 };
        fileMap[fp].count++;
        const sev = (i.issue_severity || i.extra?.severity || 'LOW').toUpperCase();
        fileMap[fp].risk += sev === 'HIGH' || sev === 'CRITICAL' ? 7 : sev === 'MEDIUM' ? 4 : 1;
    });

    const sorted = Object.entries(fileMap).sort((a, b) => b[1].risk - a[1].risk).slice(0, 5);
    if (sorted.length === 0) { el.innerHTML = '<p class="empty-msg">No files to rank</p>'; return; }

    el.innerHTML = sorted.map(([path, data], i) => {
        const name = path.split(/[/\\]/).pop() || path;
        const barPct = Math.min(100, (data.risk / Math.max(sorted[0][1].risk, 1)) * 100);
        const color = data.risk >= 7 ? '#ef4444' : data.risk >= 4 ? '#f59e0b' : '#3b82f6';
        return `<div class="top-item">
            <div class="top-rank">#${i + 1}</div>
            <div class="top-info">
                <div class="top-name">${name}</div>
                <div class="top-bar-bg"><div class="top-bar-fill" style="width:${barPct}%;background:${color}"></div></div>
            </div>
            <div class="top-score" style="color:${color}">${data.count} issues</div>
        </div>`;
    }).join('');
}

// ─── Top Urgent Issues ─────────────────────────────────────
function renderTopUrgentIssues(results) {
    const el = document.getElementById('top-urgent-issues');
    const allIssues = [];
    results.forEach(r => {
        const issues = typeof r.issues === 'string' ? JSON.parse(r.issues) : r.issues;
        issues.forEach(i => { i._tool = r.tool; allIssues.push(i); });
    });

    const scored = allIssues.map(i => {
        const sev = (i.issue_severity || i.extra?.severity || 'LOW').toUpperCase();
        const risk = sev === 'HIGH' || sev === 'CRITICAL' ? 7 : sev === 'MEDIUM' ? 4 : 1;
        return { risk, sev, text: i.issue_text || i.extra?.message || i.check_id || 'Issue', tool: i._tool };
    }).sort((a, b) => b.risk - a.risk).slice(0, 5);

    if (scored.length === 0) { el.innerHTML = '<p class="empty-msg">No issues found</p>'; return; }

    el.innerHTML = scored.map((s, i) => {
        const color = s.sev === 'HIGH' || s.sev === 'CRITICAL' ? '#ef4444' : s.sev === 'MEDIUM' ? '#f59e0b' : '#3b82f6';
        return `<div class="top-item">
            <div class="top-rank" style="background:${color}">#${i + 1}</div>
            <div class="top-info"><div class="top-name">${s.text.substring(0, 60)}</div></div>
            <div class="top-score" style="color:${color}">${s.sev}</div>
        </div>`;
    }).join('');
}

// ─── Security Score Trend Chart ────────────────────────────
async function loadTrendChart() {
    try {
        const res = await fetch(`${API_URL}/dashboard/trends`);
        const data = await res.json();
        if (data.length < 2) return;

        const labels = data.map((d, i) => `#${d.id || i + 1}`);
        const scores = data.map(d => d.security_score || 0);

        const ctx = document.getElementById('trend-chart').getContext('2d');
        if (trendChart) trendChart.destroy();

        trendChart = new Chart(ctx, {
            type: 'line',
            data: {
                labels,
                datasets: [{
                    label: 'Security Score',
                    data: scores,
                    borderColor: '#6366f1',
                    backgroundColor: 'rgba(99,102,241,0.15)',
                    fill: true, tension: 0.3, pointRadius: 4, borderWidth: 2,
                }]
            },
            options: {
                responsive: true,
                scales: {
                    y: { beginAtZero: true, max: 100, grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8' } },
                    x: { grid: { display: false }, ticks: { color: '#94a3b8' } },
                },
                plugins: { legend: { labels: { color: '#94a3b8' } } }
            }
        });
    } catch (_) {}
}

// ─── FP Learning Stats ─────────────────────────────────────
async function loadFPStats() {
    try {
        const res = await fetch(`${API_URL}/findings/stats`);
        const stats = await res.json();
        if (stats.total_findings === 0) return;

        const section = document.getElementById('fp-stats-section');
        section.classList.remove('hidden');
        document.getElementById('fp-stats-grid').innerHTML = `
            <div class="fp-stat"><span class="fp-num">${stats.total_findings}</span><span class="fp-label">Total Findings</span></div>
            <div class="fp-stat"><span class="fp-num">${stats.findings_with_feedback}</span><span class="fp-label">With Feedback</span></div>
            <div class="fp-stat"><span class="fp-num">${stats.confirmed_tp}</span><span class="fp-label">True Positives</span></div>
            <div class="fp-stat"><span class="fp-num">${stats.confirmed_fp}</span><span class="fp-label">False Positives</span></div>
            <div class="fp-stat"><span class="fp-num">${stats.fp_rate}%</span><span class="fp-label">FP Rate</span></div>
            <div class="fp-stat"><span class="fp-num">${(stats.avg_confidence * 100).toFixed(0)}%</span><span class="fp-label">Avg Confidence</span></div>
        `;
    } catch (_) {}
}

// ─── Auto-Fix Request ──────────────────────────────────────
async function requestFix(encodedIssue) {
    const issue = JSON.parse(decodeURIComponent(encodedIssue));
    const code = document.getElementById('code-editor').value;
    const language = document.getElementById('language-select').value;

    document.getElementById('fix-modal').classList.remove('hidden');
    document.getElementById('fix-content').innerHTML = `
        <div class="compare-loading"><div class="spinner"></div><p>AI is generating a secure fix...</p></div>
    `;

    try {
        const res = await fetch(`${API_URL}/generate-fix-json`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ code, language, issue })
        });
        const fix = await res.json();
        renderFix(fix);
    } catch (e) {
        document.getElementById('fix-content').innerHTML = `<p style="color:#ef4444">Error: ${e.message}</p>`;
    }
}

function renderFix(fix) {
    const conf = fix.confidence || 0;
    const confColor = conf >= 0.8 ? '#34d399' : conf >= 0.5 ? '#f59e0b' : '#ef4444';
    const confLabel = conf >= 0.8 ? 'HIGH' : conf >= 0.5 ? 'MEDIUM' : 'LOW';

    document.getElementById('fix-content').innerHTML = `
        <div class="fix-header-row">
            <span class="fix-cwe">${fix.cwe_id || 'CWE-Unknown'}</span>
            <span class="fix-confidence" style="color:${confColor}">Confidence: ${confLabel} (${(conf * 100).toFixed(0)}%)</span>
        </div>
        <p class="fix-summary"><strong>${fix.fix_summary || 'Security Fix'}</strong></p>
        <p class="fix-explanation">${fix.explanation || ''}</p>
        <div class="diff-view">
            <div class="diff-col diff-before">
                <h4><i class="fa-solid fa-xmark" style="color:#ef4444"></i> Vulnerable</h4>
                <pre>${escapeHtml(fix.before_code || '')}</pre>
            </div>
            <div class="diff-col diff-after">
                <h4><i class="fa-solid fa-check" style="color:#34d399"></i> Secure Fix</h4>
                <pre>${escapeHtml(fix.after_code || '')}</pre>
            </div>
        </div>
        <button class="copy-fix-btn" onclick="copyFix()"><i class="fa-solid fa-copy"></i> Copy Secure Code</button>
    `;
    window._lastFix = fix;
}

function escapeHtml(text) {
    return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function copyFix() {
    if (window._lastFix?.after_code) {
        navigator.clipboard.writeText(window._lastFix.after_code);
        const btn = document.querySelector('.copy-fix-btn');
        btn.innerHTML = '<i class="fa-solid fa-check"></i> Copied!';
        setTimeout(() => btn.innerHTML = '<i class="fa-solid fa-copy"></i> Copy Secure Code', 2000);
    }
}

function closeFix() {
    document.getElementById('fix-modal').classList.add('hidden');
}
