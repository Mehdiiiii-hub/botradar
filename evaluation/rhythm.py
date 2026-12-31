"""Where to put the line between a timer and a reader? Simulate both.

    python evaluation/rhythm.py

Columns are the dispersion under which a visit is called too regular. A good
threshold catches the robots of the first lines and spares the last ones. The
readers here are simulated too: this shows how the measure behaves, not how
people do.
"""

import random
from statistics import quantiles

HABITS = {
    "robot  waits 5 s": lambda d: 5 + d.gauss(0, 0.05),
    "robot  waits 5 s, slow network": lambda d: 5 + d.expovariate(2),
    "robot  waits 1 to 3 s": lambda d: d.uniform(1, 3),
    "robot  waits 1 to 10 s": lambda d: d.uniform(1, 10),
    "robot  waits 0 to 10 s": lambda d: d.uniform(0, 10),
    "reader steady (log-normal 0.8)": lambda d: d.lognormvariate(2, 0.8),
    "reader usual (log-normal 1.0)": lambda d: d.lognormvariate(2, 1.0),
    "reader erratic (log-normal 1.3)": lambda d: d.lognormvariate(2, 1.3),
}
LINES = (0.12, 0.25, 0.30, 0.33, 0.36, 0.40)


def dispersion(gaps: list[float]) -> float:
    q1, _, q3 = quantiles(gaps, n=4)
    return (q3 - q1) / (q3 + q1)


def main(visits: int = 4000) -> None:
    for pauses in (10, 15, 30):
        print(f"\n{pauses} pauses in the visit" + " " * 13 + "".join(f"{line:>7}" for line in LINES))
        for name, wait in HABITS.items():
            dice = random.Random(42)
            seen = [dispersion([wait(dice) for _ in range(pauses)]) for _ in range(visits)]
            print(f"  {name:33}" + "".join(f"{sum(x <= line for x in seen) / visits:7.0%}" for line in LINES))


if __name__ == "__main__":
    main()
