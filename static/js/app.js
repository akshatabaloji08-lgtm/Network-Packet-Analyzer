/**
 * Minimal Network Packet Analyzer - Client Logic
 */

(function () {
    'use strict';

    const state = {
        isCapturing: false,
        activeFilter: 'all',
        pollInterval: null,
        pollFrequency: 800,
        latestPacketId: 0,
        packets: [],
        alerts: [],
        knownAlertIds: new Set(),
        autoScroll: true,
        selectedPacket: null,
        searchQuery: '',
        // Chart state
        historyPps: Array(30).fill(0),
        lastTotalPackets: 0,
        lastPollTime: Date.now(),
        charts: { protocol: null, timeline: null }
    };

    const elements = {
        statusPulse: document.getElementById('statusPulse'),
        statusLabel: document.getElementById('statusLabel'),
        uptimeCounter: document.getElementById('uptimeCounter'),

        interfaceSelect: document.getElementById('interfaceSelect'),
        startCaptureBtn: document.getElementById('startCaptureBtn'),
        stopCaptureBtn: document.getElementById('stopCaptureBtn'),
        clearCaptureBtn: document.getElementById('clearCaptureBtn'),
        exportCsvBtn: document.getElementById('exportCsvBtn'),

        simMenuBtn: document.getElementById('simMenuBtn'),
        simDropdown: document.getElementById('simDropdown'),
        simNormalBtn: document.getElementById('simNormalBtn'),
        simScanBtn: document.getElementById('simScanBtn'),
        simFloodBtn: document.getElementById('simFloodBtn'),

        threatAlertBanner: document.getElementById('threatAlertBanner'),
        threatBannerTitle: document.getElementById('threatBannerTitle'),
        threatBannerDetail: document.getElementById('threatBannerDetail'),
        threatBannerDismiss: document.getElementById('threatBannerDismiss'),

        statTotalPackets: document.getElementById('statTotalPackets'),
        statPacketsSub: document.getElementById('statPacketsSub'),
        statTotalVolume: document.getElementById('statTotalVolume'),
        statVolumeSub: document.getElementById('statVolumeSub'),
        statPps: document.getElementById('statPps'),
        statTotalAlerts: document.getElementById('statTotalAlerts'),
        statAlertsSub: document.getElementById('statAlertsSub'),

        threatLogCard: document.getElementById('threatLogCard'),
        threatCountBadge: document.getElementById('threatCountBadge'),
        threatList: document.getElementById('threatList'),

        // Charts
        topSourcesList: document.getElementById('topSourcesList'),

        packetSearchInput: document.getElementById('packetSearchInput'),
        filterPills: document.getElementById('filterPills'),
        customBpfInput: document.getElementById('customBpfInput'),
        autoScrollToggle: document.getElementById('autoScrollToggle'),
        feedCounter: document.getElementById('feedCounter'),
        tableScrollWrap: document.getElementById('tableScrollWrap'),
        packetsTableBody: document.getElementById('packetsTableBody'),

        packetModalBackdrop: document.getElementById('packetModalBackdrop'),
        modalPacketId: document.getElementById('modalPacketId'),
        modalProtoBadge: document.getElementById('modalProtoBadge'),
        modalCloseBtn: document.getElementById('modalCloseBtn'),
        modalDismissBtn: document.getElementById('modalDismissBtn'),
        copyJsonBtn: document.getElementById('copyJsonBtn'),
        mTime: document.getElementById('mTime'),
        mLength: document.getElementById('mLength'),
        mIpVer: document.getElementById('mIpVer'),
        mTtl: document.getElementById('mTtl'),
        mSrcIp: document.getElementById('mSrcIp'),
        mDstIp: document.getElementById('mDstIp'),
        mSrcPort: document.getElementById('mSrcPort'),
        mDstPort: document.getElementById('mDstPort'),
        mFlags: document.getElementById('mFlags'),
        mSynFlag: document.getElementById('mSynFlag'),
        mInfoDetail: document.getElementById('mInfoDetail'),
        mHexDump: document.getElementById('mHexDump'),
        mAsciiDump: document.getElementById('mAsciiDump')
    };

    // Helper: format bytes
    function formatBytes(bytes) {
        if (!bytes || bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    // Helper: format seconds to HH:MM:SS
    function formatTime(seconds) {
        const hrs = Math.floor(seconds / 3600);
        const mins = Math.floor((seconds % 3600) / 60);
        const secs = seconds % 60;
        return [hrs, mins, secs].map(v => v < 10 ? '0' + v : v).join(':');
    }

    // ─── Chart Initialization ──────────────────────────────────────────────────

    // Shared chart defaults — muted, minimal palette
    const CHART_COLORS = {
        TCP:   '#60a5fa',
        UDP:   '#c084fc',
        DNS:   '#fbbf24',
        ICMP:  '#34d399',
        OTHER: '#52525b'
    };

    const GRID_COLOR  = 'rgba(255,255,255,0.05)';
    const TICK_COLOR  = '#52525b';
    const FONT_FAMILY = "'JetBrains Mono', monospace";

    function initCharts() {
        // ── 1. Protocol Donut ───────────────────────────────────────────────
        const protoCtx = document.getElementById('protocolChart').getContext('2d');
        state.charts.protocol = new Chart(protoCtx, {
            type: 'doughnut',
            data: {
                labels: ['TCP', 'UDP', 'DNS', 'ICMP', 'OTHER'],
                datasets: [{
                    data: [0, 0, 0, 0, 0],
                    backgroundColor: Object.values(CHART_COLORS),
                    borderColor: '#121215',
                    borderWidth: 2,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '68%',
                animation: { duration: 400 },
                plugins: {
                    legend: {
                        position: 'right',
                        labels: {
                            color: TICK_COLOR,
                            font: { family: FONT_FAMILY, size: 11 },
                            boxWidth: 8,
                            padding: 10
                        }
                    },
                    tooltip: {
                        backgroundColor: '#18181b',
                        titleColor: '#f4f4f5',
                        bodyColor: '#a1a1aa',
                        borderColor: '#27272a',
                        borderWidth: 1,
                        padding: 8,
                        callbacks: {
                            label: ctx => ` ${ctx.label}: ${ctx.formattedValue} pkts`
                        }
                    }
                }
            }
        });

        // ── 2. Traffic Timeline ─────────────────────────────────────────────
        const timeCtx = document.getElementById('timelineChart').getContext('2d');
        const grad = timeCtx.createLinearGradient(0, 0, 0, 160);
        grad.addColorStop(0, 'rgba(96, 165, 250, 0.18)');
        grad.addColorStop(1, 'rgba(96, 165, 250, 0)');

        state.charts.timeline = new Chart(timeCtx, {
            type: 'line',
            data: {
                labels: Array(30).fill(''),
                datasets: [{
                    label: 'pps',
                    data: state.historyPps,
                    borderColor: '#60a5fa',
                    backgroundColor: grad,
                    borderWidth: 1.5,
                    pointRadius: 0,
                    pointHoverRadius: 3,
                    pointHoverBackgroundColor: '#60a5fa',
                    tension: 0.4,
                    fill: true
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: false,
                scales: {
                    x: { display: false },
                    y: {
                        beginAtZero: true,
                        grid: { color: GRID_COLOR },
                        ticks: {
                            color: TICK_COLOR,
                            font: { family: FONT_FAMILY, size: 10 },
                            maxTicksLimit: 5
                        }
                    }
                },
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        backgroundColor: '#18181b',
                        titleColor: '#f4f4f5',
                        bodyColor: '#a1a1aa',
                        borderColor: '#27272a',
                        borderWidth: 1,
                        padding: 8,
                        callbacks: {
                            title: () => 'Throughput',
                            label: ctx => ` ${ctx.parsed.y} pps`
                        }
                    }
                }
            }
        });
    }

    // Update charts from snapshot data
    function updateCharts(data) {
        // ── Protocol donut ──────────────────────────────────────────────────
        if (state.charts.protocol && data.protocol_distribution) {
            const dist = data.protocol_distribution;
            state.charts.protocol.data.datasets[0].data = [
                dist.TCP   || 0,
                dist.UDP   || 0,
                dist.DNS   || 0,
                dist.ICMP  || 0,
                dist.OTHER || 0
            ];
            state.charts.protocol.update();
        }

        // ── Traffic rate timeline ───────────────────────────────────────────
        if (state.charts.timeline) {
            const now = Date.now();
            const deltaSec = (now - state.lastPollTime) / 1000;
            state.lastPollTime = now;

            const deltaPackets = Math.max(0, (data.total_packets || 0) - state.lastTotalPackets);
            state.lastTotalPackets = data.total_packets || 0;

            const pps = deltaSec > 0 ? Math.round(deltaPackets / deltaSec) : 0;
            state.historyPps.shift();
            state.historyPps.push(pps);

            state.charts.timeline.data.datasets[0].data = [...state.historyPps];
            state.charts.timeline.update('none');
        }

        // ── Top Sources list ────────────────────────────────────────────────
        if (data.top_sources && elements.topSourcesList) {
            elements.topSourcesList.innerHTML = '';
            if (data.top_sources.length === 0) {
                elements.topSourcesList.innerHTML = '<li class="talker-empty">No traffic yet</li>';
            } else {
                const max = data.top_sources[0][1] || 1;
                data.top_sources.forEach(([ip, count]) => {
                    const li = document.createElement('li');
                    li.className = 'talker-item';
                    const pct = Math.round((count / max) * 100);
                    li.innerHTML = `
                        <span class="talker-ip">${ip}</span>
                        <div class="talker-bar-wrap">
                            <div class="talker-bar" style="width:${pct}%"></div>
                        </div>
                        <span class="talker-count">${count}</span>
                    `;
                    li.addEventListener('click', () => {
                        elements.packetSearchInput.value = ip;
                        state.searchQuery = ip;
                        renderTable();
                    });
                    elements.topSourcesList.appendChild(li);
                });
            }
        }
    }

    // ─── Interfaces ───────────────────────────────────────────────────────────
    async function loadInterfaces() {
        try {
            const res = await fetch('/api/interfaces');
            const ifaces = await res.json();
            elements.interfaceSelect.innerHTML = '';

            const defaultOpt = document.createElement('option');
            defaultOpt.value = '';
            defaultOpt.textContent = 'All Interfaces (Default)';
            elements.interfaceSelect.appendChild(defaultOpt);

            ifaces.forEach(iface => {
                const opt = document.createElement('option');
                opt.value = iface.id;
                opt.textContent = `${iface.name} (${iface.ip})`;
                elements.interfaceSelect.appendChild(opt);
            });
        } catch (e) {
            elements.interfaceSelect.innerHTML = '<option value="">Default Interface</option>';
        }
    }

    // Protocol tag styling
    function getProtoTag(proto) {
        const p = (proto || 'OTHER').toUpperCase();
        let css = 'tag-other';
        if (p === 'TCP') css = 'tag-tcp';
        else if (p === 'UDP') css = 'tag-udp';
        else if (p === 'DNS') css = 'tag-dns';
        else if (p === 'ICMP') css = 'tag-icmp';
        else if (p === 'HTTPS') css = 'tag-https';
        return `<span class="tag-proto ${css}">${p}</span>`;
    }

    function escapeHtml(str) {
        if (!str) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    // Matches filter logic
    function matchesFilter(p) {
        if (state.activeFilter !== 'all') {
            const proto = (p.protocol || '').toLowerCase();
            const target = state.activeFilter.toLowerCase();
            if (target === 'https') {
                if (proto !== 'tcp' && p.destination_port !== 443 && p.source_port !== 443) return false;
            } else if (proto !== target) {
                return false;
            }
        }

        if (state.searchQuery) {
            const q = state.searchQuery.toLowerCase();
            const text = `${p.source_ip} ${p.destination_ip} ${p.source_port} ${p.destination_port} ${p.protocol} ${p.info} ${p.flags_str}`.toLowerCase();
            if (!text.includes(q)) return false;
        }

        return true;
    }

    // Build row element
    function createRow(p) {
        const tr = document.createElement('tr');
        tr.dataset.id = p.id;

        const src = `${p.source_ip}${p.source_port !== '-' ? ':' + p.source_port : ''}`;
        const dst = `${p.destination_ip}${p.destination_port !== '-' ? ':' + p.destination_port : ''}`;

        tr.innerHTML = `
            <td class="w-id">${p.id}</td>
            <td class="w-time">${p.timestamp}</td>
            <td class="w-proto">${getProtoTag(p.protocol)}</td>
            <td class="w-ip" title="${src}">${src}</td>
            <td class="w-arr">&rarr;</td>
            <td class="w-ip" title="${dst}">${dst}</td>
            <td class="w-len">${p.size} B</td>
            <td class="w-info" title="${p.info || p.summary}">${escapeHtml(p.info || p.summary || '-')}</td>
            <td class="w-btn"><button class="btn-inspect">View</button></td>
        `;

        tr.addEventListener('click', () => openModal(p));
        return tr;
    }

    // Render table
    function renderTable() {
        const filtered = state.packets.filter(matchesFilter);
        elements.packetsTableBody.innerHTML = '';

        if (filtered.length === 0) {
            const emptyTr = document.createElement('tr');
            emptyTr.className = 'empty-row';
            emptyTr.innerHTML = `
                <td colspan="9">
                    <div class="empty-state">
                        <p class="empty-title">${state.searchQuery ? 'No matching packets' : 'No packets captured'}</p>
                        <p class="empty-desc">${state.searchQuery ? 'Try adjusting your search query or filter.' : 'Click Start Capture or choose Simulate to view traffic.'}</p>
                    </div>
                </td>
            `;
            elements.packetsTableBody.appendChild(emptyTr);
        } else {
            const fragment = document.createDocumentFragment();
            // Show latest 250 matching
            filtered.slice(-250).forEach(p => fragment.appendChild(createRow(p)));
            elements.packetsTableBody.appendChild(fragment);

            if (state.autoScroll) {
                elements.tableScrollWrap.scrollTop = elements.tableScrollWrap.scrollHeight;
            }
        }

        elements.feedCounter.textContent = `${filtered.length} packets`;
    }

    // Ingest new packets
    function appendPackets(newPackets) {
        if (!newPackets || newPackets.length === 0) return;

        if (elements.packetsTableBody.querySelector('.empty-row')) {
            elements.packetsTableBody.innerHTML = '';
        }

        const fragment = document.createDocumentFragment();
        let added = 0;

        newPackets.forEach(p => {
            state.packets.push(p);
            if (state.packets.length > 500) {
                state.packets.shift();
            }

            if (matchesFilter(p)) {
                fragment.appendChild(createRow(p));
                added++;
            }
        });

        if (added > 0) {
            elements.packetsTableBody.appendChild(fragment);

            // Cap DOM elements
            while (elements.packetsTableBody.children.length > 250) {
                elements.packetsTableBody.removeChild(elements.packetsTableBody.firstChild);
            }

            if (state.autoScroll) {
                elements.tableScrollWrap.scrollTop = elements.tableScrollWrap.scrollHeight;
            }
        }

        const filteredCount = state.packets.filter(matchesFilter).length;
        elements.feedCounter.textContent = `${filteredCount} packets`;
    }

    // Update alerts
    function handleAlerts(alerts) {
        if (!alerts || alerts.length === 0) return;

        let hasNew = false;
        alerts.forEach(a => {
            if (!state.knownAlertIds.has(a.id)) {
                state.knownAlertIds.add(a.id);
                state.alerts.push(a);
                hasNew = true;

                elements.threatAlertBanner.classList.remove('hidden');
                elements.threatBannerTitle.textContent = a.type.replace('_', ' ');
                elements.threatBannerDetail.textContent = a.message;
            }
        });

        const count = state.alerts.length;
        elements.statTotalAlerts.textContent = count;

        if (count > 0) {
            elements.statAlertsSub.textContent = 'Active threats';
            elements.statAlertsSub.className = 'stat-sub text-danger';

            elements.threatLogCard.classList.remove('hidden');
            elements.threatCountBadge.textContent = count;
            elements.threatList.innerHTML = '';

            state.alerts.slice(-6).reverse().forEach(a => {
                const div = document.createElement('div');
                div.className = 'threat-row';
                div.innerHTML = `
                    <span class="threat-row-text font-mono">${escapeHtml(a.message)}</span>
                    <span class="threat-row-time font-mono">${a.timestamp}</span>
                `;
                elements.threatList.appendChild(div);
            });
        }
    }

    // Polling
    async function pollSnapshot() {
        try {
            const res = await fetch(`/api/packets?since=${state.latestPacketId}&limit=150`);
            if (!res.ok) return;
            const data = await res.json();

            // Status
            state.isCapturing = data.is_capturing;
            if (data.is_capturing) {
                elements.statusPulse.className = 'status-indicator pulse-active';
                elements.statusLabel.textContent = data.is_simulating ? 'Live Demo Stream' : 'Recording';
                elements.startCaptureBtn.disabled = true;
                elements.stopCaptureBtn.disabled = false;
            } else {
                elements.statusPulse.className = 'status-indicator';
                elements.statusLabel.textContent = data.last_error ? 'Error' : 'Idle';
                elements.startCaptureBtn.disabled = false;
                elements.stopCaptureBtn.disabled = true;
            }

            elements.uptimeCounter.textContent = formatTime(data.uptime_seconds || 0);

            // Metrics
            elements.statTotalPackets.textContent = (data.total_packets || 0).toLocaleString();
            elements.statPacketsSub.textContent = `${state.packets.length} in buffer`;
            elements.statTotalVolume.textContent = formatBytes(data.total_bytes);
            elements.statPps.innerHTML = `${data.pps || 0} <span class="unit">pps</span>`;

            // Packets
            if (data.packets && data.packets.length > 0) {
                appendPackets(data.packets);
                state.latestPacketId = data.latest_id;
            }

            // Alerts
            handleAlerts(data.alerts);

            // Charts
            updateCharts(data);

        } catch (e) {
            console.warn('Poll error:', e);
        }
    }

    // Modal
    function openModal(p) {
        state.selectedPacket = p;
        elements.modalPacketId.textContent = `#${String(p.id).padStart(4, '0')}`;
        elements.modalProtoBadge.textContent = p.protocol || 'UNKNOWN';

        elements.mTime.textContent = p.timestamp || '-';
        elements.mLength.textContent = `${p.size || 0} bytes`;
        elements.mIpVer.textContent = p.ip_version || 'IPv4';
        elements.mTtl.textContent = p.ttl || '-';

        elements.mSrcIp.textContent = p.source_ip || '-';
        elements.mDstIp.textContent = p.destination_ip || '-';
        elements.mSrcPort.textContent = p.source_port !== '-' ? p.source_port : 'N/A';
        elements.mDstPort.textContent = p.destination_port !== '-' ? p.destination_port : 'N/A';
        elements.mFlags.textContent = p.flags_str || 'None';
        elements.mSynFlag.textContent = p.tcp_syn ? 'Yes' : 'No';

        elements.mInfoDetail.textContent = p.info || p.summary || '-';
        elements.mHexDump.textContent = p.hex_preview || 'No hex payload';
        elements.mAsciiDump.textContent = p.ascii_preview || 'No ASCII representation';

        elements.packetModalBackdrop.classList.remove('hidden');
    }

    function closeModal() {
        elements.packetModalBackdrop.classList.add('hidden');
        state.selectedPacket = null;
    }

    // Simulation helper
    async function triggerSimulation(mode, count) {
        try {
            await fetch('/api/simulate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ mode: mode, count: count })
            });
            elements.simDropdown.classList.remove('show');
            pollSnapshot();
        } catch (e) {
            console.error('Simulate error:', e);
        }
    }

    function setupEvents() {
        // Start capture
        elements.startCaptureBtn.addEventListener('click', async () => {
            const iface = elements.interfaceSelect.value;
            const customBpf = elements.customBpfInput.value.trim();
            const filter = customBpf || (state.activeFilter !== 'all' ? state.activeFilter : null);

            try {
                const res = await fetch('/api/start', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ interface: iface, filter: filter })
                });
                const result = await res.json();
                if (result.success) {
                    pollSnapshot();
                } else {
                    alert(`Could not start capture: ${result.message}`);
                }
            } catch (e) {
                alert(`Error: ${e.message}`);
            }
        });

        // Stop capture
        elements.stopCaptureBtn.addEventListener('click', async () => {
            await fetch('/api/stop', { method: 'POST' });
            pollSnapshot();
        });

        // Clear buffer
        elements.clearCaptureBtn.addEventListener('click', async () => {
            await fetch('/api/clear', { method: 'POST' });
            state.packets = [];
            state.alerts = [];
            state.knownAlertIds.clear();
            state.latestPacketId = 0;

            elements.statTotalPackets.textContent = '0';
            elements.statTotalVolume.textContent = '0 B';
            elements.statPps.innerHTML = '0.0 <span class="unit">pps</span>';
            elements.statTotalAlerts.textContent = '0';
            elements.statAlertsSub.textContent = 'None detected';
            elements.statAlertsSub.className = 'stat-sub text-muted';
            elements.threatAlertBanner.classList.add('hidden');
            elements.threatLogCard.classList.add('hidden');

            // Reset chart state
            state.historyPps = Array(30).fill(0);
            state.lastTotalPackets = 0;
            if (state.charts.protocol) {
                state.charts.protocol.data.datasets[0].data = [0, 0, 0, 0, 0];
                state.charts.protocol.update();
            }
            if (state.charts.timeline) {
                state.charts.timeline.data.datasets[0].data = [...state.historyPps];
                state.charts.timeline.update('none');
            }
            if (elements.topSourcesList) {
                elements.topSourcesList.innerHTML = '<li class="talker-empty">No traffic yet</li>';
            }

            renderTable();
            pollSnapshot();
        });


        // Export CSV
        elements.exportCsvBtn.addEventListener('click', () => {
            window.location.href = '/api/export';
        });

        // Simulation Menu Toggle
        elements.simMenuBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            elements.simDropdown.classList.toggle('show');
        });

        document.addEventListener('click', (e) => {
            if (!elements.simMenuBtn.contains(e.target)) {
                elements.simDropdown.classList.remove('show');
            }
        });

        elements.simNormalBtn.addEventListener('click', () => triggerSimulation('normal', 25));
        elements.simScanBtn.addEventListener('click', () => triggerSimulation('port_scan', 25));
        elements.simFloodBtn.addEventListener('click', () => triggerSimulation('syn_flood', 50));

        // Filter pills
        elements.filterPills.addEventListener('click', (e) => {
            const pill = e.target.closest('.pill');
            if (!pill) return;

            elements.filterPills.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
            pill.classList.add('active');

            state.activeFilter = pill.dataset.filter;
            renderTable();
        });

        // Search input
        elements.packetSearchInput.addEventListener('input', (e) => {
            state.searchQuery = e.target.value.trim();
            renderTable();
        });

        // Auto-scroll toggle
        elements.autoScrollToggle.addEventListener('change', (e) => {
            state.autoScroll = e.target.checked;
        });

        // Dismiss alert banner
        elements.threatBannerDismiss.addEventListener('click', () => {
            elements.threatAlertBanner.classList.add('hidden');
        });

        // Modal
        elements.modalCloseBtn.addEventListener('click', closeModal);
        elements.modalDismissBtn.addEventListener('click', closeModal);
        elements.packetModalBackdrop.addEventListener('click', (e) => {
            if (e.target === elements.packetModalBackdrop) closeModal();
        });

        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && !elements.packetModalBackdrop.classList.contains('hidden')) {
                closeModal();
            }
        });

        elements.copyJsonBtn.addEventListener('click', () => {
            if (!state.selectedPacket) return;
            navigator.clipboard.writeText(JSON.stringify(state.selectedPacket, null, 2))
                .then(() => {
                    const original = elements.copyJsonBtn.textContent;
                    elements.copyJsonBtn.textContent = 'Copied!';
                    setTimeout(() => { elements.copyJsonBtn.textContent = original; }, 1500);
                });
        });
    }

    async function init() {
        initCharts();
        setupEvents();
        await loadInterfaces();
        pollSnapshot();
        state.pollInterval = setInterval(pollSnapshot, state.pollFrequency);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

})();
