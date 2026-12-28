def clamp(value, low, high):
    return max(low, min(high, value))


def slugify(name):
    return name.strip().lower().replace(" ", "-")
