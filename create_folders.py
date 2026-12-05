
from pathlib import Path

folders = [
    "collector",
    "detection",
    "database",
    "dashboard/templates",
    "reports",
    "tests",
    "data",
    "docs/screenshots"
]

for folder in folders:
    Path(folder).mkdir(parents=True, exist_ok=True)

print("SOC project folders created successfully!")
