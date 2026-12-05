
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from urllib.request import urlopen

BASE_DIR = Path(__file__).resolve().parent
DASHBOARD_URL = "http://127.0.0.1:5000"

processes = []


def start_service(name, command):

    print(f"[STARTING] {name}")

    process = subprocess.Popen(
        command,
        cwd=str(BASE_DIR)
    )

    processes.append((name, process))

    print(f"[STARTED] {name}")


def wait_for_dashboard(timeout=30):

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:

        try:
            with urlopen(DASHBOARD_URL, timeout=2) as response:
                if response.status == 200:
                    return True

        except Exception:
            time.sleep(1)

    return False


def stop_services():

    print("\nStopping SOC services...")

    for name, process in reversed(processes):

        if process.poll() is None:

            process.terminate()

            try:
                process.wait(timeout=5)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        print(f"[STOPPED] {name}")

    print("SOC system stopped.")


def main():

    print("=" * 55)
    print("SOC THREAT DETECTION SYSTEM")
    print("=" * 55)

    try:

        start_service(
            "Flask Dashboard",
            [sys.executable, "-u", "web_app.py"]
        )

        if not wait_for_dashboard():
            raise RuntimeError("Dashboard failed to start.")

        start_service(
            "Continuous Monitoring",
            [sys.executable, "-u", "monitor.py"]
        )

        start_service(
            "Email Notification Worker",
            [
                sys.executable,
                "-u",
                "-m",
                "notifications.retry_worker"
            ]
        )

        print("=" * 55)
        print("SOC SERVICES STARTED")
        print(f"Dashboard: {DASHBOARD_URL}")
        print(f"Emails: {DASHBOARD_URL}/notifications")
        print("Press Ctrl+C to stop all services.")
        print("=" * 55)

        webbrowser.open(DASHBOARD_URL)

        while True:

            for name, process in processes:

                if process.poll() is not None:
                    raise RuntimeError(
                        f"{name} stopped unexpectedly."
                    )

            time.sleep(2)

    except KeyboardInterrupt:
        print("\nShutdown requested.")

    except Exception as error:
        print(f"SOC system error: {error}")

    finally:
        stop_services()


if __name__ == "__main__":
    main()
