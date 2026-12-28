def predict(scenario) -> list[bool]:
    info = scenario.info()
    print("The window holds", info["window_size"], "numbers.")

    answers = []
    for one in info["packets"]:
        print(one["packet"], "has the number", one["sequence"], "and a valid tag:", one["valid_tag"])
        # TODO: what must the receiver remember from the packets before this one?
        # For now this says that every packet is rejected.
        answers.append(False)

    # One answer for each packet, in this order: True if the receiver accepts it.
    return answers
