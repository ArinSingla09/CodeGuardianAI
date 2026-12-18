"""Loyalty points."""
import math
import statistics


def points_for(total, tier):
    bonus = {"gold": 2.0, "silver": 1.5}.get(tier, 1.0)
    return math.floor(total * bonus)


def averagePoints(history):
    return sum(history) / len(history)
