#!/usr/bin/env python3

import sys
import os
import csv
import collections
import threading
import argparse

from scapy.all import *
import matplotlib.pyplot as plt
import matplotlib.animation as animation
from matplotlib import style


def extant_file(x):
    """
    'Type' for argparse - checks that file exists and opens for readonly.
    """
    if not os.path.exists(x):
        # Argparse uses the ArgumentTypeError to give a rejection message like:
        # error: argument input: x does not exist
        raise argparse.ArgumentTypeError(f"{x} does not exist")
    return open(x, mode='r', newline='', encoding='utf-8')

def output_file(x):
    """
    'Type' for argparse - Opens file and attaches to stdout.
    """
    sys.stdout = open(x,'w')


def update_pie_chart(i):
    # Get Dictionary of (Vendor, Occurances) sorted Desc by Occurances
    vendors_list = [value if value != None else "Unknown" for value in found_devices.values()]
    if len(vendors_list) > 0:
        vendors_count = collections.Counter(vendors_list)
        vendors_sorted = dict(vendors_count.most_common())
        
        #Clear and redraw pie chart
        ax1.clear()
        plt.title('MAC Addresses by Vendor')
        ax1.pie(
            vendors_sorted.values(),
            labels=vendors_sorted.keys(),
            autopct='%1.1f%%',
            shadow=True,
            startangle=180
        )

def vendor_lookup(mac):
    mac_prefix = mac.upper()
    # Check down to 3 byte prefix 'XX:XX:XX'
    while len(mac_prefix) >= 8:
        if mac_prefix in vendors:
            return vendors[mac_prefix]
        mac_prefix = mac_prefix[:-1]

def add_mac(mac):
    if mac not in excluded_macs and mac not in found_devices:
        vendor_name = vendor_lookup(mac)
        found_devices[mac] = vendor_name
        if not args.quiet:
            print(f"{mac} {vendor_name}")
            sys.stdout.flush()

def PacketHandler(pkt):
    if pkt.haslayer(Dot11):
        add_mac(pkt[Dot11].addr2)
    elif pkt.haslayer(Ether):
        add_mac(pkt[Ether].src)


if __name__ == "__main__":

    parser = argparse.ArgumentParser(description="Script utilizing Scapy and MatPlotLib to Harvest MAC Addresses from packets via a Wireless NIC in Monitor Mode")

    parser.add_argument("-V", "--vendors", dest="vendor_file", type=extant_file, default="mac-vendors-export.csv", action="store", help="Specify file for MAC Vendors list. Format: ###### Vendor. Defaults to mac_vendors.txt")
    parser.add_argument("-I", "--import", dest="import_file", type=extant_file, action="store", help="Specify file of MAC Addresses to import to Harvested list. Format: ##:##:##:##:##:## Vendor")
    parser.add_argument("-E", "--exclude", dest="exclude_file", type=extant_file, action="store", help="Specify file of MAC Addresses to exclude from Harvested list. Format: ##:##:##:##:##:## Vendor")

    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument("-O", "--output", dest="output_file", type=output_file, action="store", help="Specify file to output harvested MAC Addresses. Defaults to stdout")
    output_group.add_argument("-q", "--quiet", default=False, action="store_true", help="Do not output harvested MAC Addresses")

    parser.add_argument("-g","--graph", default=False, action="store_true", help="Display graph of Vendors by percentage of Harvested MAC Addresses. Default False")

    scan_group = parser.add_mutually_exclusive_group(required=True)
    scan_group.add_argument("-d", "--disable", default=False, action="store_true", help="Disable Scanning")
    scan_group.add_argument("-i", "--interface", dest="interface", action="store", help="Wireless Interface to scan with (Assumed to already be in Monitor Mode)")

    args = parser.parse_args()


    # Open MAC address Database. Format: ###### Vendor
    with args.vendor_file as vendor_file:
        reader = csv.DictReader(vendor_file)
        vendors = {row['Mac Prefix'].upper():row['Vendor Name'] for row in reader}


    excluded_macs = []
    if args.exclude_file != None:
        for mac in args.exclude_file:
            excluded_macs.append(mac.strip().split()[0])

    found_devices = {}
    if args.import_file != None:
        for mac in args.import_file:
            add_mac(mac.strip().split()[0])

    if not args.disable:
        if args.graph:
            # Start Packet Sniffer in separate thread
            t = threading.Thread(target=sniff, kwargs={"iface": args.interface, "prn": PacketHandler})
            t.start()
        else:
            sniff(iface=args.interface, prn=PacketHandler)

    if args.graph:
        # Setup Pie Chart, Begin refresh, and show initial graph
        style.use('fivethirtyeight')
        fig = plt.figure()
        ax1 = fig.add_subplot(1,1,1)
        update_pie_chart(0)
        ani = animation.FuncAnimation(fig, update_pie_chart, interval=1000, frames=None, cache_frame_data=False)
        plt.show()

