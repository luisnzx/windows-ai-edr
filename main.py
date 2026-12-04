import argparse
import logging
import signal
import sys

from config import EDR_MODE, EXTRA_WATCH_DIRS, WATCH_DIR
from edr.agent import EDRAgent
from edr.sensor_etw import ETWSysmonSensor
from edr.sensor_userspace import UserSpaceSensor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def main():
    parser = argparse.ArgumentParser(description="Windows AI EDR - Sensor y Triaje Autónomo")
    parser.add_argument(
        "--mode",
        choices=["userspace", "etw"],
        default=EDR_MODE,
        help="Modo de telemetría: userspace (sin admin) o etw (Admin + Sysmon)",
    )
    parser.add_argument(
        "--watch-dir",
        default=WATCH_DIR,
        help="Carpeta vigilada contra cifrado ransomware por entropía",
    )
    args = parser.parse_args()

    agent = EDRAgent()
    if args.mode == "etw":
        watch_dirs = list(dict.fromkeys([args.watch_dir] + EXTRA_WATCH_DIRS))
        sensor = ETWSysmonSensor(on_event=agent.handle_event, watch_dirs=watch_dirs)
    else:
        sensor = UserSpaceSensor(watch_dir=args.watch_dir, on_event=agent.handle_event)

    def shutdown(signum, frame):
        print("\nDeteniendo Windows AI EDR...")
        sensor.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    sensor.start()


if __name__ == "__main__":
    main()
