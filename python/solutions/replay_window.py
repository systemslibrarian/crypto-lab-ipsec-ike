def predict(scenario) -> list[bool]:
    info = scenario.info()
    size = info["window_size"]

    highest = 0        # the highest number that the receiver accepted so far
    accepted = set()   # all numbers that it accepted

    answers = []
    for one in info["packets"]:
        number = one["sequence"]

        # The window ends at the highest accepted number and holds "size" numbers.
        too_old = number <= highest - size
        replay = number in accepted
        ok = not too_old and not replay and one["valid_tag"]

        # Only an accepted packet changes the window. A bad tag must not change anything.
        if ok:
            accepted.add(number)
            highest = max(highest, number)
        answers.append(ok)
    return answers
