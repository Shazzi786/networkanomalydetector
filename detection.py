import asyncio
import pyshark

def capture_start(interface_name):

    print("Starting capture...")


    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    capture = pyshark.LiveCapture(interface=interface_name, eventloop=loop)

    for packet in capture.sniff_continuously(packet_count=5):

        print(packet.highest_layer)


if __name__ == "__main__":
    capture_start('wlp0s20f3')