def clamp(value, low, high):
    return max(low, min(high, value))


def as_list(value):
    if value is None:
        return []
    return list(value)
