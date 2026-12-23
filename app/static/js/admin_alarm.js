/**
 * Real-Time SOC Anomaly Alarm & Live Alert Message Popup (Admin Only)
 * Polls /admin/api/latest-alert every 4s and plays Web Audio alarm + shows popup when a new anomaly arrives.
 */
(function () {
    const POLL_INTERVAL_MS = 4000;
    const STORAGE_ANOM_KEY = 'soc_last_seen_anomaly_id';
    const STORAGE_ALERT_KEY = 'soc_last_seen_alert_id';
    const STORAGE_MUTE_KEY = 'soc_alarm_muted';

    let audioCtx = null;
    let initialized = false;

    function isMuted() {
        return localStorage.getItem(STORAGE_MUTE_KEY) === 'true';
    }

    function updateAlarmButtonUI() {
        const btn = document.getElementById('adminAlarmToggle');
        if (!btn) return;
        const muted = isMuted();
        if (muted) {
            btn.className = 'btn btn-sm btn-outline-secondary';
            btn.innerHTML = '<i class="bi bi-volume-mute-fill me-1"></i> Alarm Muted';
        } else {
            btn.className = 'btn btn-sm btn-outline-warning';
            btn.innerHTML = '<i class="bi bi-bell-fill me-1"></i> Alarm ON';
        }
    }

    function unlockAudio() {
        if (!audioCtx) {
            const Ctx = window.AudioContext || window.webkitAudioContext;
            if (Ctx) audioCtx = new Ctx();
        }
        if (audioCtx && audioCtx.state === 'suspended') {
            audioCtx.resume().catch(() => {});
        }
    }

    function playAlarmSound(severity) {
        if (isMuted()) return;
        unlockAudio();
        if (!audioCtx) return;

        const now = audioCtx.currentTime;
        const isUrgent = (severity === 'Critical' || severity === 'High');
        const pattern = isUrgent ? [880, 660, 880, 660, 980] : [740, 587, 740];

        pattern.forEach((freq, idx) => {
            const osc = audioCtx.createOscillator();
            const gain = audioCtx.createGain();
            osc.type = isUrgent ? 'sawtooth' : 'triangle';
            osc.frequency.setValueAtTime(freq, now + idx * 0.16);
            gain.gain.setValueAtTime(0.14, now + idx * 0.16);
            gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.16 + 0.14);
            osc.connect(gain);
            gain.connect(audioCtx.destination);
            osc.start(now + idx * 0.16);
            osc.stop(now + idx * 0.16 + 0.15);
        });
    }

    function showDesktopNotification(event) {
        if (!('Notification' in window)) return;
        if (Notification.permission === 'granted') {
            new Notification(`INSIDER THREAT ALARM: ${event.risk_category} (${event.risk_score}/100)`, {
                body: `${event.username}: ${event.activity_description}\n${event.reason}`
            });
        }
    }

    function showAlertToast(event) {
        const container = document.getElementById('socAlarmToastContainer');
        if (!container) return;

        const borderColor = (event.risk_category === 'Critical') ? '#ef4444'
            : (event.risk_category === 'High') ? '#f97316' : '#f59e0b';

        const toastEl = document.createElement('div');
        toastEl.className = 'toast show text-white mb-2 shadow-lg';
        toastEl.setAttribute('role', 'alert');
        toastEl.style.cssText = `background-color: #151f38; border: 2px solid ${borderColor}; min-width: 340px; max-width: 420px;`;

        toastEl.innerHTML = `
            <div class="toast-header text-white" style="background-color: rgba(239, 68, 68, 0.2); border-bottom: 1px solid rgba(255,255,255,0.1);">
                <i class="bi bi-exclamation-triangle-fill text-danger me-2"></i>
                <strong class="me-auto">ANOMALY ALARM &bull; ${event.risk_category.toUpperCase()}</strong>
                <small class="text-warning fw-bold">${event.risk_score}/100</small>
                <button type="button" class="btn-close btn-close-white ms-2" data-bs-dismiss="toast"></button>
            </div>
            <div class="toast-body small">
                <div class="fw-bold text-info mb-1">User: ${event.username} <span class="text-secondary fw-normal">(${event.ip_address})</span></div>
                <div class="text-white mb-1">${event.activity_description}</div>
                <div class="text-secondary mb-2" style="font-size: 0.78rem;">${event.reason}</div>
                <div class="d-flex justify-content-between align-items-center">
                    <span class="text-secondary" style="font-size: 0.72rem;">${event.timestamp}</span>
                    <a href="${event.investigate_url}" class="btn btn-sm btn-danger py-0 px-2" style="font-size: 0.75rem;">
                        Investigate
                    </a>
                </div>
            </div>
        `;
        container.prepend(toastEl);
    }

    function checkLatestAlert() {
        fetch('/admin/api/latest-alert', { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
            .then(r => r.ok ? r.json() : null)
            .then(data => {
                if (!data) return;
                const latestAlert = data.latest_alert_id || 0;
                const savedAlert = sessionStorage.getItem(STORAGE_ALERT_KEY);

                if (!initialized && savedAlert === null) {
                    sessionStorage.setItem(STORAGE_ALERT_KEY, String(latestAlert));
                    initialized = true;
                    return;
                }
                initialized = true;

                const prevAlert = parseInt(savedAlert || '0', 10);

                if (latestAlert > prevAlert && data.event) {
                    sessionStorage.setItem(STORAGE_ALERT_KEY, String(latestAlert));
                    playAlarmSound(data.event.risk_category);
                    showAlertToast(data.event);
                    showDesktopNotification(data.event);
                }
            })
            .catch(() => {});
    }

    window.triggerSocTestAlarm = function () {
        unlockAudio();
        playAlarmSound('Critical');
        showAlertToast({
            username: 'Test Simulation',
            ip_address: '127.0.0.1',
            risk_category: 'Critical',
            risk_score: 92.5,
            activity_description: 'Test Security Alarm & Message Dispatch',
            reason: 'Manual alarm test verified by administrator.',
            timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
            investigate_url: '/alerts/'
        });
    };

    document.addEventListener('DOMContentLoaded', function () {
        updateAlarmButtonUI();
        document.addEventListener('click', unlockAudio, { once: true });

        const toggleBtn = document.getElementById('adminAlarmToggle');
        if (toggleBtn) {
            toggleBtn.addEventListener('click', function () {
                unlockAudio();
                const nextMuted = !isMuted();
                localStorage.setItem(STORAGE_MUTE_KEY, String(nextMuted));
                updateAlarmButtonUI();
                if (!nextMuted) {
                    playAlarmSound('Medium');
                    if ('Notification' in window && Notification.permission === 'default') {
                        Notification.requestPermission().catch(() => {});
                    }
                }
            });
        }

        checkLatestAlert();
        setInterval(checkLatestAlert, POLL_INTERVAL_MS);
    });
})();
