"""
job_queue.py: Offline async job queue for handling large PCAP batches without blocking HTTP threads.
Uses a file-based job store to track progress without requiring external infrastructure like Redis/Celery.
"""

import os
import json
import re
import uuid
import threading
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Any, Optional

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
JOBS_DIR = os.path.join(BASE_DIR, 'jobs')
os.makedirs(JOBS_DIR, exist_ok=True)

# Single global process pool for offline async jobs
_executor = ThreadPoolExecutor(max_workers=2)
_jobs_lock = threading.Lock()
# Jobs submitted by this process; any other job file left queued/running is orphaned.
_owned_jobs: set = set()
_resume_lock = threading.Lock()

_JOB_ID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')


def _job_path(job_id: str) -> str:
    # Job IDs come from URLs; only app-issued UUIDs may become file names.
    if not isinstance(job_id, str) or not _JOB_ID.match(job_id):
        raise ValueError('Invalid job id')
    return os.path.join(JOBS_DIR, f"{job_id}.json")

def _read_job(job_id: str) -> Optional[Dict[str, Any]]:
    import time
    try:
        path = _job_path(job_id)
    except ValueError:
        return None
    for _ in range(5):
        if not os.path.exists(path):
            return None
        try:
            with _jobs_lock:
                with open(path, 'r') as f:
                    return json.load(f)
        except (json.JSONDecodeError, PermissionError):
            time.sleep(0.05)
    return None

def _write_job(job_id: str, data: Dict[str, Any]):
    path = _job_path(job_id)
    tmp_path = path + ".tmp"
    with _jobs_lock:
        with open(tmp_path, 'w') as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)

def enqueue_filter_job(upload_ids: List[str], skip_filter: bool = False) -> str:
    job_id = str(uuid.uuid4())
    job_data = {
        'job_id': job_id,
        'status': 'queued',
        'progress_pct': 0.0,
        'total_files': len(upload_ids),
        'processed_files': 0,
        # Optional, persisted scope for result pages.  Existing job files do
        # not need this field and remain readable.
        'upload_ids': list(upload_ids),
        'errors': [],
        'outcomes': [],
        'stats': {
            'packet_count': 0,
            'flow_count': 0,
            'whatsapp_count': 0,
            'bypass_mode': skip_filter,
            'total_raw_packets': 0,
        }
    }
    _write_job(job_id, job_data)
    _submit(job_id, upload_ids, skip_filter)
    return job_id


def _submit(job_id: str, upload_ids: List[str], skip_filter: bool) -> None:
    _owned_jobs.add(job_id)
    _executor.submit(_process_filter_job, job_id, upload_ids, skip_filter)


def recover_interrupted_jobs() -> int:
    """Mark jobs a previous process left queued/running as interrupted. Returns the count."""
    count = 0
    for name in os.listdir(JOBS_DIR):
        job_id = name[:-len('.json')]
        if not name.endswith('.json') or job_id in _owned_jobs or not _JOB_ID.match(job_id):
            continue
        job = _read_job(job_id)
        if job and job.get('status') in ('queued', 'running'):
            job['status'] = 'interrupted'
            job.pop('current_file', None)
            job.setdefault('errors', []).append(
                'The application stopped before this job finished. Resume it to process the remaining files.')
            _write_job(job_id, job)
            count += 1
    return count


def resume_job(job_id: str) -> bool:
    """Re-run an interrupted filter job on the files it had not finished."""
    with _resume_lock:  # a double click must not start the job twice
        job = _read_job(job_id)
        if not job or job.get('status') != 'interrupted' or not isinstance(job.get('upload_ids'), list):
            return False
        finished = {outcome.get('upload_id') for outcome in job.get('outcomes', [])}
        remaining = [upload_id for upload_id in job['upload_ids'] if upload_id not in finished]
        job['status'] = 'queued'
        _write_job(job_id, job)
        _submit(job_id, remaining, bool(job.get('stats', {}).get('bypass_mode')))
        return True

def get_job_status(job_id: str) -> Optional[Dict[str, Any]]:
    return _read_job(job_id)

def _process_filter_job(job_id: str, upload_ids: List[str], skip_filter: bool):
    """Run the worker and leave a durable terminal state on worker failure."""
    try:
        _process_filter_job_inner(job_id, upload_ids, skip_filter)
    except Exception as exc:
        job_data = _read_job(job_id)
        if job_data:
            job_data['status'] = 'failed'
            job_data.setdefault('errors', []).append(f'Job worker failed: {exc}')
            _write_job(job_id, job_data)


def _process_filter_job_inner(job_id: str, upload_ids: List[str], skip_filter: bool):
    from src.webapp.db_registry import get_upload, update_filtered_evidence, remove_filtered_evidence, update_status
    from src.webapp.db_analysis import insert_whatsapp_packets, clear_upload_packets, insert_crypto_flows, upsert_upload_metrics
    from src.analysis_readiness import begin_upload_analysis, complete_upload_analysis, fail_upload_analysis
    from src.pipeline import process_pcap_to_whatsapp_packets
    from src.capture_evidence import write_filtered_capture
    import time
    
    import sqlite3
    from src.webapp.db_analysis import ANALYSIS_DB_PATH
    from src.webapp.db_registry import REGISTRY_DB_PATH
    for db_path in [ANALYSIS_DB_PATH, REGISTRY_DB_PATH]:
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA cache_size=-64000")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.commit()
        conn.close()

    job_data = _read_job(job_id)
    if not job_data:
        return
        
    job_data['status'] = 'running'
    _write_job(job_id, job_data)
    
    FILTERED_PCAP_FOLDER = os.path.join(BASE_DIR, 'Filtered_PCAP')
    
    def _filtered_path(uid, filename, file_format):
        stem = os.path.splitext(filename)[0]
        extension = '.pcapng' if file_format == 'pcapng' else '.pcap'
        return os.path.join(FILTERED_PCAP_FOLDER, uid, f'{stem}_WF{extension}')
    
    for idx, upload_id in enumerate(upload_ids):
        # Reload from disk each iteration — prevents stale state under concurrent workers
        job_data = _read_job(job_id)
        if not job_data:
            return

        upload = get_upload(upload_id)
        if not upload:
            job_data['errors'].append(f"Upload {upload_id} not found.")
            job_data.setdefault('outcomes', []).append({
                'upload_id': upload_id, 'status': 'missing_upload'
            })
            job_data['processed_files'] += 1
            job_data['progress_pct'] = round((job_data['processed_files'] / job_data['total_files']) * 100, 1) if job_data['total_files'] else 100.0
            _write_job(job_id, job_data)
            continue
            
        # Use the stored batch_id; fall back to upload_id for legacy null rows
        effective_batch_id = upload.get('batch_id') or upload_id
        file_format = upload.get('file_format') or 'pcap'
        outcome_status = 'error'
        written = 0
        stats = {}
        packets = []
        crypto_data = ([], [])

        try:
            begin_upload_analysis(upload)
            # ── 1. Parse / classify ─────────────────────────────────────
            if file_format == 'json':
                from src.importers.json_importer import process_json_to_whatsapp_packets
                stats, packets, _ = process_json_to_whatsapp_packets(upload['stored_path'])
            elif file_format == 'csv':
                from src.importers.csv_importer import process_csv_to_whatsapp_packets
                stats, packets, _ = process_csv_to_whatsapp_packets(upload['stored_path'])
            else:
                subscriber_ips = []
                raw_subscribers = upload.get('subscriber_ips') or ''
                if isinstance(raw_subscribers, str):
                    subscriber_ips = [ip.strip() for ip in raw_subscribers.split(',') if ip.strip()]
                expected = upload.get('capture_packet_count') or 0

                def report(packets_read, upload_id=upload_id, expected=expected):
                    job_data['current_file'] = {'upload_id': upload_id, 'packets_read': packets_read,
                                                'packets_total': expected or None}
                    if expected and job_data['total_files']:
                        fraction = min(packets_read / expected, 0.99)
                        job_data['progress_pct'] = round(
                            (job_data['processed_files'] + fraction) / job_data['total_files'] * 100, 1)
                    _write_job(job_id, job_data)

                stats, packets, _, crypto_data = process_pcap_to_whatsapp_packets(
                    upload['stored_path'],
                    keep_all_traffic=skip_filter,
                    capture_id=upload_id,
                    explicit_subscriber_ips=subscriber_ips,
                    progress=report,
                )
                
            # ── 2. Evidence handling ────────────────────────────────────
            if skip_filter:
                # Bypass mode: consume packet generator to populate stats, but do not
                # write filtered captures or populate forensic DB tables because unfiltered
                # traffic contains mixed non-WhatsApp traffic ineligible for forensic classification.
                for _ in packets: pass
                remove_filtered_evidence(upload, status='bypass_no_output')
                clear_upload_packets(upload_id)
                outcome_status = 'bypass_no_output'

            elif file_format in ('json', 'csv'):
                # Imported formats: no filtered PCAP output, but packets DO go into DB
                clear_upload_packets(upload_id)
                if packets:
                    _, packet_numbers = insert_whatsapp_packets(effective_batch_id, upload_id, upload['filename'], packets)
                    _ = stats.get('packet_count')
                update_filtered_evidence(upload_id, status='imported')
                outcome_status = 'imported'
            else:
                # PCAP / PCAPNG: write a filtered output file
                clear_upload_packets(upload_id)
                _, packet_numbers = insert_whatsapp_packets(effective_batch_id, upload_id, upload['filename'], packets)
                _ = stats.get('packet_count')
                destination = _filtered_path(upload_id, upload['filename'], file_format)
                if os.path.exists(destination):
                    os.remove(destination)
                    
                if packet_numbers:
                    try:
                        written = write_filtered_capture(
                            upload['stored_path'], destination, packet_numbers,
                            file_format, stats.get('packet_count')
                        )
                    except ValueError as exc:
                        import logging
                        logging.warning(f"Failed to write filtered capture for {upload['filename']}: {exc}")
                        job_data['errors'].append(f"{upload['filename']}: capture: {exc}")
                        written = 0
                else:
                    written = 0
                    
                if written and os.path.isfile(destination):
                    update_filtered_evidence(upload_id, destination, file_format, written, 'filtered_output_created')
                    outcome_status = 'filtered_output_created'
                else:
                    update_filtered_evidence(upload_id, status='no_whatsapp_match')
                    outcome_status = 'no_whatsapp_match'
                
            # Stats are complete only after the packet generator was consumed above.
            if stats.get('capture_damage'):
                job_data['errors'].append(
                    f"{upload['filename']}: capture damaged ({stats['capture_damage']}); "
                    f"analysed the {stats.get('packet_count', 0)} packets before it."
                )

            # ── 3. Crypto flows ─────────────────────────────────────────
            if not skip_filter and file_format not in ('json', 'csv'):
                c_flows, c_events = crypto_data
                if c_flows:
                    insert_crypto_flows(effective_batch_id, upload_id, c_flows, c_events)
            
            # ── 4. Persist batch metrics ────────────────────────────────
            upsert_upload_metrics(upload_id, effective_batch_id, {
                'packet_count':      stats.get('packet_count', 0),
                'flow_count':        stats.get('flow_count', 0),
                'whatsapp_count':    stats.get('whatsapp_count', 0),
                'detected_os':       stats.get('detected_os', 'unknown'),
                'bypass_mode':       skip_filter,
                'total_raw_packets': stats.get('total_raw_packets', stats.get('packet_count', 0)),
                'pass1_accepted':    stats.get('pass1_accepted', 0),
                'pass2_dns_accepted':stats.get('pass2_dns_accepted', 0),
                'rejected_no_signal':stats.get('rejected_no_signal', 0),
                'non_ip_count':      stats.get('non_ip_count', 0),
                'reconciliation_ok': stats.get('reconciliation_ok', True),
            })
            
            # ── 5. Optional TShark crypto analysis ─────────────────────
            update_status(upload_id, 'filtered')
            from src.webapp.crypto_service import enabled as crypto_enabled, analyze as analyze_crypto
            if crypto_enabled() and not skip_filter and file_format in ('pcap', 'pcapng'):
                try:
                    analyze_crypto(upload_id)
                except Exception as exc:
                    job_data['errors'].append(f"{upload['filename']}: crypto: {exc}")

            if skip_filter:
                fail_upload_analysis(upload_id, "Bypass-retained traffic is not eligible for the forensic AI views")
            else:
                complete_upload_analysis(upload_id)
                update_status(upload_id, 'analyzed')
                    
            # Accumulate job-level stats
            job_data['stats']['packet_count']      += stats.get('packet_count', 0)
            job_data['stats']['total_raw_packets'] += stats.get('total_raw_packets', stats.get('packet_count', 0))
            job_data['stats']['flow_count']        += stats.get('flow_count', 0)
            job_data['stats']['whatsapp_count']    += stats.get('whatsapp_count', 0)
            
        except Exception as e:
            logging.exception("Filter job %s failed for upload %s", job_id, upload_id)
            update_status(upload_id, 'error')
            try:
                fail_upload_analysis(upload_id, e)
            except Exception:
                logging.exception("Could not record failed analysis for upload %s", upload_id)
            job_data['errors'].append(f"{upload['filename']}: {str(e)}")
            outcome_status = 'error'
            
        job_data.setdefault('outcomes', []).append({
            'upload_id': upload_id,
            'filename':  upload['filename'],
            'status':    outcome_status,
        })
            
        job_data.pop('current_file', None)
        job_data['processed_files'] += 1
        job_data['progress_pct'] = round((job_data['processed_files'] / job_data['total_files']) * 100, 1) if job_data['total_files'] else 100.0
        _write_job(job_id, job_data)
        
    try:
        from src.webapp.db_analysis import _connect as _ac
        conn = _ac()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.close()
    except Exception:
        pass

    job_data['status'] = 'completed_with_errors' if job_data['errors'] else 'completed'
    job_data['progress_pct'] = 100.0
    _write_job(job_id, job_data)
