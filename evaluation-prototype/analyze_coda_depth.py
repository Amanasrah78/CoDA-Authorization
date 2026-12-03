import csv
import statistics
from collections import defaultdict

DEPTH_FILE = "results/coda_depth_scaling_1000_FINAL.csv"

data = defaultdict(lambda: {
    "validation": [],
    "online": []
})

with open(DEPTH_FILE) as f:
    reader = csv.DictReader(f)

    for row in reader:
        d = int(row["depth"])

        data[d]["validation"].append(
            float(row["cod_validation_ms"])
        )

        data[d]["online"].append(
            float(row["internal_online_ms"])
        )


def linear_regression(xs, ys):
    xbar = statistics.mean(xs)
    ybar = statistics.mean(ys)

    numerator = sum(
        (x - xbar) * (y - ybar)
        for x, y in zip(xs, ys)
    )

    denominator = sum(
        (x - xbar) ** 2
        for x in xs
    )

    slope = numerator / denominator
    intercept = ybar - slope * xbar

    predictions = [
        intercept + slope * x
        for x in xs
    ]

    ss_res = sum(
        (y - p) ** 2
        for y, p in zip(ys, predictions)
    )

    ss_tot = sum(
        (y - ybar) ** 2
        for y in ys
    )

    r2 = 1 - ss_res / ss_tot

    return slope, intercept, r2


depths = sorted(data)

validation_means = [
    statistics.mean(data[d]["validation"])
    for d in depths
]

online_means = [
    statistics.mean(data[d]["online"])
    for d in depths
]


v_slope, v_intercept, v_r2 = linear_regression(
    depths,
    validation_means
)

o_slope, o_intercept, o_r2 = linear_regression(
    depths,
    online_means
)


print("DEPTHS:", depths)

print()
print("VALIDATION MEANS:")
for d, value in zip(depths, validation_means):
    print(d, round(value, 6))

print()
print("ONLINE MEANS:")
for d, value in zip(depths, online_means):
    print(d, round(value, 6))

print()
print("VALIDATION REGRESSION")
print("slope_ms_per_hop =", round(v_slope, 6))
print("slope_us_per_hop =", round(v_slope * 1000, 3))
print("intercept_ms =", round(v_intercept, 6))
print("R2 =", round(v_r2, 6))

print()
print("ONLINE REGRESSION")
print("slope_ms_per_hop =", round(o_slope, 6))
print("slope_us_per_hop =", round(o_slope * 1000, 3))
print("intercept_ms =", round(o_intercept, 6))
print("R2 =", round(o_r2, 6))
