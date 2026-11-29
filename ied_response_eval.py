"""Exploratory compromised-IED response-flood experiment (not original E1).

Calibrates only on the chronological pre-attack portion of this capture.
Reports all alert incidents and timing matches, not ground-truth precision.
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

CAPTURE = Path('work/ied10_final_messages.csv')
LOG = Path.home() / 'h-drive/Modbus Dataset/attack/compromised-ied/attack logs/03-26-2023/03-26-2023-1.csv'
OUT = Path('work/ied_response_eval')
SOURCE = '185.175.0.5'
TARGET = '185.175.0.2'
WINDOW = 0.1
INCIDENT_GAP = 5.0


def counts(times):
    return np.arange(1, len(times) + 1) - np.searchsorted(times, times - WINDOW, side='right')


def run():
    log = pd.read_csv(LOG)
    log['time'] = pd.to_datetime(log['Timestamp'].astype(str), format='mixed', utc=True, errors='coerce')
    log = log[log['time'].notna()].copy()
    log['ts'] = log['time'].map(lambda dt: dt.timestamp())

    msgs = pd.read_csv(CAPTURE, usecols=['ts', 'src', 'dst', 'direction'], low_memory=False)
    capture_start = float(msgs['ts'].min())
    capture_end = float(msgs['ts'].max())
    matching_log = log[(log['ts'] >= capture_start) & (log['ts'] <= capture_end)]
    floods = matching_log[matching_log['Attack'].str.contains('Starting Query flooding', case=False, na=False)].sort_values('ts')
    if floods.empty:
        raise SystemExit('No query-flooding starts inside this capture')
    first_attack = float(matching_log['ts'].min())
    cutoff = first_attack - 60.0
    responses = msgs[(msgs['direction'] == 'response') & (msgs['src'] == SOURCE) & (msgs['dst'] == TARGET)]
    times = np.sort(responses['ts'].to_numpy(dtype=float))
    train = times[(times >= capture_start) & (times < cutoff)]
    if len(train) == 0:
        raise SystemExit('No pre-attack response data available for calibration')
    benign_peak = int(counts(train).max())
    threshold = benign_peak + 1

    # Apply the threshold only to later traffic, never to the training period.
    c = counts(times)
    triggers = times[(times >= cutoff) & (c >= threshold)]
    incidents = []
    for t in triggers:
        if incidents and t - incidents[-1]['end_ts'] <= INCIDENT_GAP:
            incidents[-1]['end_ts'] = float(t)
            incidents[-1]['trigger_events'] += 1
        else:
            incidents.append({'start_ts': float(t - WINDOW), 'end_ts': float(t), 'trigger_events': 1})

    def matched(attack_time):
        # A rate window can start <=0.1 s before attack time, or extend up to 1 s after it.
        return any(i['start_ts'] <= attack_time + 1.0 and i['end_ts'] >= attack_time - WINDOW for i in incidents)

    rows = []
    for _, f in floods.iterrows():
        t = float(f['ts'])
        near = times[(times >= t - WINDOW) & (times <= t + 1.0)]
        peak = int(counts(near).max()) if len(near) else 0
        rows.append({'attack_utc': f['time'].isoformat(), 'attack_ts': t,
                     'response_peak_0.1s_near_event': peak,
                     'incident_overlap': matched(t)})

    # Exclude +/-60s around ANY logged event, not just flooding.
    # These are off-log incidents, NOT confirmed false positives.
    logged_times = matching_log['ts'].to_numpy(dtype=float)
    off_log = sum(not np.any((logged_times >= i['start_ts'] - 60) &
                                  (logged_times <= i['end_ts'] + 60)) for i in incidents)
    OUT.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(incidents, columns=['start_ts','end_ts','trigger_events']).to_csv(OUT / 'l2r_incidents.csv', index=False)
    pd.DataFrame(rows).to_csv(OUT / 'flood_episode_matches.csv', index=False)
    info = {'threshold': threshold, 'pre_attack_peak': benign_peak,
            'training_messages': len(train), 'training_cutoff_ts': cutoff,
            'total_incidents': len(incidents), 'off_log_incidents_not_verified_fp': off_log,
            'flood_events': len(rows), 'flood_events_with_overlap': sum(r['incident_overlap'] for r in rows),
            'warning': 'Exploratory same-capture chronological calibration; no held-out benign PCAP or packet-level ground-truth check.'}
    (OUT / 'summary.json').write_text(json.dumps(info, indent=2))
    print('Calibrated on pre-attack responses:', len(train))
    print('Pre-attack max per 0.1s:', benign_peak)
    print('Frozen L2R threshold:', threshold)
    print('L2R incidents:', len(incidents))
    print('Incidents >60s from any log entry (NOT confirmed FP):', off_log)
    print('Floods with overlapping incidents:', sum(r['incident_overlap'] for r in rows), '/', len(rows))
    print('Results saved to:', OUT)


if __name__ == '__main__':
    run()
