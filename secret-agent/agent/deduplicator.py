def deduplicate(records):
    unique = {}
    print(f"[DEBUG] Before dedup: {len(records)} records")

    for record in records:
        key = (
            record["secret_value_hash"],
            record["repo"]
        )

        if key not in unique:
            # Initialize locations list
            record["locations"] = [{
                "file": record["file_path"],
                "line": record["line_number"]
            }]
            unique[key] = record

        else:
            existing = unique[key]

            # Merge tools
            existing["found_by"] = list(
                set(existing["found_by"] + record["found_by"])
            )

            # Boost confidence if found by multiple tools
            if len(existing["found_by"]) > 1:
                existing["confidence"] = "high"

            # Add new location if different
            new_location = {
                "file": record["file_path"],
                "line": record["line_number"]
            }

            if new_location not in existing["locations"]:
                existing["locations"].append(new_location)
        print(f"[DEBUG] After dedup: {len(unique)} records")


    return list(unique.values())
