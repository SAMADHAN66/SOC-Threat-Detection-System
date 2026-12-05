
import logging
import xml.etree.ElementTree as ET

import win32evtlog
import pywintypes

logger = logging.getLogger("Windows-Collector")

NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}

CHANNELS = {
    "Security": [4624, 4625, 4688, 1102],

    "Microsoft-Windows-PowerShell/Operational": [
        4104
    ],

    "Microsoft-Windows-Sysmon/Operational": [
        1, 3, 11, 22, 26
    ]
}


def parse_event_xml(xml_text, channel):

    root = ET.fromstring(xml_text)
    system = root.find("e:System", NS)

    event_id = int(
        system.findtext("e:EventID", namespaces=NS)
    )

    record_id = system.findtext(
        "e:EventRecordID", namespaces=NS
    )

    timestamp = system.find(
        "e:TimeCreated", NS
    ).get("SystemTime")

    computer = system.findtext(
        "e:Computer",
        default="Unknown",
        namespaces=NS
    )

    fields = {}

    for item in root.findall("e:EventData/e:Data", NS):

        name = item.get("Name")

        if name:
            fields[name] = item.text or ""

    return {
        "event_id": event_id,
        "record_id": record_id,
        "channel": channel,
        "timestamp": timestamp,
        "computer": computer,

        "username": (
            fields.get("TargetUserName")
            or fields.get("User")
            or fields.get("SubjectUserName")
            or "Unknown"
        ),

        "source_ip": (
            fields.get("IpAddress")
            or fields.get("SourceIp")
            or "Unknown"
        ),

        "destination_ip": fields.get("DestinationIp"),

        "destination_port": fields.get("DestinationPort"),

        "image": (
            fields.get("Image")
            or fields.get("NewProcessName")
            or ""
        ),

        "message": " ".join([
            fields.get("Image", ""),
            fields.get("NewProcessName", ""),
            fields.get("CommandLine", ""),
            fields.get("ScriptBlockText", "")
        ]),

        "file_path": fields.get("TargetFilename", ""),

        "dns_query": fields.get("QueryName", "")
    }


def collect_channel(channel, event_ids, minutes=15):

    conditions = " or ".join(
        f"EventID={event_id}"
        for event_id in event_ids
    )

    milliseconds = minutes * 60 * 1000

    query = (
        f"*[System[({conditions}) and "
        f"TimeCreated[timediff(@SystemTime)"
        f" <= {milliseconds}]]]"
    )

    flags = (
        win32evtlog.EvtQueryChannelPath
        | win32evtlog.EvtQueryReverseDirection
    )

    events = []

    handle = win32evtlog.EvtQuery(
        channel, flags, query
    )

    try:

        while len(events) < 5000:

            try:
                records = win32evtlog.EvtNext(
                    handle, 100
                )

            except pywintypes.error as error:

                if error.winerror == 259:
                    break

                raise

            if not records:
                break

            for record in records:

                try:

                    xml_text = win32evtlog.EvtRender(
                        record,
                        win32evtlog.EvtRenderEventXml
                    )

                    events.append(
                        parse_event_xml(xml_text, channel)
                    )

                finally:
                    record.Close()

    finally:
        handle.Close()

    return events


def collect_windows_events(minutes=15):

    all_events = []

    for channel, event_ids in CHANNELS.items():

        try:

            events = collect_channel(
                channel, event_ids, minutes
            )

            all_events.extend(events)

            logger.info(
                "%s: %s events",
                channel,
                len(events)
            )

        except Exception as error:

            logger.error(
                "Unable to read %s: %s",
                channel,
                error
            )

    return all_events


if __name__ == "__main__":

    logging.basicConfig(level=logging.INFO)

    events = collect_windows_events()

    print("=" * 55)
    print("LIVE WINDOWS EVENT COLLECTION")
    print("=" * 55)

    print(f"Total events collected: {len(events)}")

    for event in events[:10]:

        print(
            "Event ID:", event["event_id"],
            "| Source:", event["channel"],
            "| Time:", event["timestamp"]
        )

    print("=" * 55)
    print("Collection test completed.")
