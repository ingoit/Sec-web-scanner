"""Background worker: consumes the scan queue in a dedicated thread.

Runs automatically inside the web process (see main.py lifespan), and can also
run standalone:  python -m app.worker
"""
import queue
import threading

from . import database
from .scanner.engine import run_scan_sync, resume_stale_scans

scan_queue: "queue.Queue[int]" = queue.Queue()
_worker_thread: threading.Thread | None = None


def enqueue_scan(scan_id: int):
    scan_queue.put(scan_id)


def _work_loop():
    while True:
        scan_id = scan_queue.get()
        try:
            run_scan_sync(scan_id)
        except Exception:
            pass
        finally:
            scan_queue.task_done()


def start_worker():
    global _worker_thread
    resume_stale_scans()
    for row in database.query("SELECT id FROM scans WHERE status = 'queued'"):
        scan_queue.put(row["id"])
    if _worker_thread is None or not _worker_thread.is_alive():
        _worker_thread = threading.Thread(target=_work_loop, daemon=True)
        _worker_thread.start()
