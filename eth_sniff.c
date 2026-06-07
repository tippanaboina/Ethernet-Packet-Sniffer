/*
 * ============================================================================
 *  File:        eth_sniff.c
 *  Project:     Ethernet Packet Sniffer (libpcap)
 *  Author:      Keerthi Tippanaboina
 *  Created:     November 2025
 *  Platform:    Linux (Ubuntu 24.04 / WSL2), gcc, libpcap, pthread
 *
 *  Description:
 *    Command-line Ethernet packet sniffer. Captures frames via libpcap
 *    (live interface or saved pcap file) and dissects them layer by
 *    layer: Ethernet -> optional 802.1Q VLAN -> IPv4 / IPv6 / ARP ->
 *    TCP / UDP / ICMP. Each parsed field is printed in human-readable
 *    form.
 *  * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <stdint.h>

#include "queue.h"
#include <pthread.h>
#include <signal.h>
#include <string.h>

/*
 * Ethernet frame:
 *
 *   +-------------+-------------+-------+----------+-------------+
 *   | Dst MAC (6) | Src MAC (6) | VLAN  | EtherType| Payload     |
 *   |             |             |  (4)  |   (2)    |             |
 *   +-------------+-------------+-------+----------+-------------+
 *   |<-- 0-5  -->|<-- 6-11 -->| (opt) |<- 12-13 ->|<- 14+ ->|
 *
 *   VLAN tag (when EtherType[12..13] = 0x8100):
 *     +-----+-----+
 *     | TCI | Eth |   TCI: PCP(3) | DEI(1) | VID(12)
 *     +-----+-----+
 *
 *
 *   IPv4 header (20 bytes, more if Options present):
 *
 *   +-----+-----+----+----+----+-----+-------+--------+
 *   | Ver | IHL | DSCP/ECN |  Total Length             |
 *   +-----+-----+----+-----+----+----+-----+----------+
 *   |   Identification    | Flags |  Fragment Offset  |
 *   +---------------------+-------+-------------------+
 *   |  TTL  | Protocol    |    Header Checksum        |
 *   +-------+-------------+---------------------------+
 *   |              Source IP (4 bytes)                |
 *   +-------------------------------------------------+
 *   |            Destination IP (4 bytes)             |
 *   +-------------------------------------------------+
 *
 *   We use:
 *     +0   low nibble = IHL (header length in 4-byte words)
 *     +9   Protocol   (1 = ICMP, 6 = TCP, 17 = UDP)
 *     +12  Src IP     (4 bytes)
 *     +16  Dst IP     (4 bytes)
 *
 *
 * *
 * IPv6 header (40 bytes, fixed):
 *
 *   +-----+----+----+--------+-----+--------+-----+
 *   | Ver |  Traffic Class   |    Flow Label       |
 *   +-----+------------------+---------------------+
 *   |  Payload Length        | NextHdr | HopLimit  |
 *   +------------------------+---------+-----------+
 *   |             Source IP (16 bytes)             |
 *   +----------------------------------------------+
 *   |           Destination IP (16 bytes)          |
 *   +----------------------------------------------+
 *
 *   We use:
 *     +6   Next Header  (6 = TCP, 17 = UDP, 58 = ICMPv6)
 *     +7   Hop Limit
 *     +8   Src IP   (16 bytes)
 *     +24  Dst IP   (16 bytes)
 *
 *
 *
 * ARP packet (28 bytes for IPv4-over-Ethernet):
 *
 *   +---------------+---------------+
 *   |   HW Type     |  Proto Type   |
 *   +-------+-------+---------------+
 *   |HW Len |PrLen  |  Operation    |
 *   +-------+-------+---------------+
 *   |        Sender MAC (6)         |
 *   +-------------------------------+
 *   |        Sender IP (4)          |
 *   +-------------------------------+
 *   |        Target MAC (6)         |
 *   +-------------------------------+
 *   |        Target IP (4)          |
 *   +-------------------------------+
 *
 *   We use:
 *     +6   Operation (1 = request, 2 = reply)
 *     +8   Sender MAC
 *     +14  Sender IP
 *     +18  Target MAC
 *     +24  Target IP
 *
 *
 * TCP header (20 bytes minimum):
 *
 *   +-----------------+-----------------+
 *   |   Src Port (2)  |   Dst Port (2)  |
 *   +-----------------+-----------------+
 *   |         Sequence Number           |
 *   +-----------------------------------+
 *   |       Acknowledgment Number       |
 *   +---------+---+---------------------+
 *   |Data Off |   |    Flags (1)        |
 *   +---------+---+---------------------+
 *   |   Window Size   |    Checksum     |
 *   +-----------------+-----------------+
 *
 *   We use:
 *     +0   Src Port  (2 bytes)
 *     +2   Dst Port  (2 bytes)
 *     +13  Flags     (bit0=FIN, bit1=SYN, bit2=RST, bit3=PSH, bit4=ACK)
 *
 *
 * UDP header (8 bytes):
 *
 *   +-----------------+-----------------+
 *   |   Src Port (2)  |   Dst Port (2)  |
 *   +-----------------+-----------------+
 *   |    Length (2)   |   Checksum (2)  |
 *   +-----------------+-----------------+
 *
 *   We use:
 *     +0   Src Port  (2 bytes)
 *     +2   Dst Port  (2 bytes)
 *
 *
 * ICMP header (4 bytes, then variable body):
 *
 *   +-------+-------+---------------+
 *   | Type  | Code  |   Checksum    |
 *   +-------+-------+---------------+
 *   |       Rest of Header          |
 *   +-------------------------------+
 *
 *   We use:
 *     +0   Type
 *     +1   Code
 */

/* Global state shared by the two threads. */
static queue_t       g_queue;        /* the bounded queue                  */
static pcap_t       *g_pcap = NULL;  /* libpcap handle (used by signal)    */


/**********Function Declaration */
void dissect_ipv4(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset);
void dissect_ipv6(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset);
void dissect_arp(const u_char *packetd_ptr,uint32_t packet_len, uint32_t offset);
void dissect_tcp(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset);
void dissect_udp(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset);
void dissect_icmp(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset);


/* Parse Ethernet L2: MACs, optional VLAN tag, EtherType.
 * Dispatch to L3 dissector. */
void dissect_ethernet(const u_char *packetd_ptr, const struct pcap_pkthdr *pkthdr)
{
    uint32_t offset = 0;
    uint32_t packet_len = pkthdr->caplen;
    if (pkthdr->caplen > 14)
    {
        /* Bytes 0-5: destination MAC */
        printf("Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
               packetd_ptr[offset + 0], packetd_ptr[offset + 1], packetd_ptr[offset + 2],
               packetd_ptr[offset + 3], packetd_ptr[offset + 4], packetd_ptr[offset + 5]);

        /* Bytes 6-11: source MAC */
        printf("Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
               packetd_ptr[offset + 6], packetd_ptr[offset + 7], packetd_ptr[offset + 8],
               packetd_ptr[offset + 9], packetd_ptr[offset + 10], packetd_ptr[offset + 11]);

        /* Type of ethernet*/
        uint32_t ethertype = (packetd_ptr[offset + 12] << 8) | packetd_ptr[offset + 13];
        offset += 14;

        if (ethertype == 0x8100)
        {
            /* VLAN has 4 bytes */
            /* First 16 bits are protocol*/
            uint32_t tci = (packetd_ptr[offset] << 8) | packetd_ptr[offset + 1];
            /*Later three bits are priority*/
            uint32_t pcp = (tci >> 13) & 0x07;
            /*VID ID 12 bits*/
            uint32_t vid = tci & 0x0FFF;
            printf("VLAN: ID=%d  PCP=%d\n", vid, pcp);

            ethertype = (packetd_ptr[offset + 2] << 8) | packetd_ptr[offset + 3];
            offset += 4;
        }

        /*Ethernet type */
        printf("EtherType: 0x%04x\n", ethertype);

        /* Dispatch to the L3 dissector */
        if (ethertype == 0x0800)
        {
            dissect_ipv4(packetd_ptr, packet_len, offset);
        }
        else if (ethertype == 0x86DD)
        {
            dissect_ipv6(packetd_ptr, packet_len, offset);
        }
        else if (ethertype == 0x0806)
        {
            dissect_arp(packetd_ptr, packet_len, offset); 
        }
        else
        {
            printf("Unhandled EtherType: 0x%04x\n", ethertype);
        }
    }
    
}

/* libpcap callback (runs on capture thread).
 * Pushes a copy of the frame to the queue and returns immediately. */
void call_me(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packetd_ptr)
{
    queue_push(&g_queue, &pkthdr->ts, pkthdr->caplen, pkthdr->len, packetd_ptr);
}

/* Consumer loop (runs on main thread).
 * Pops frames, runs the dissectors, prints. Exits when queue is closed. */
static uint64_t decoder_loop(void)
{
    uint64_t decoded = 0;
    frame_t fr;

    while (queue_pop(&g_queue, &fr))
    {
        struct pcap_pkthdr hdr;
        hdr.ts = fr.ts;
        hdr.caplen = fr.caplen;
        hdr.len = fr.origlen;

        printf("---- packet #%lu ----\n", (unsigned long)(decoded + 1));
        dissect_ethernet(fr.data, &hdr);
        printf("\n");

        decoded++;
    }

    return decoded;
}

/* Parse IPv4 header, then dispatch to TCP/UDP/ICMP. */
void dissect_ipv4(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset)
{
    if (packet_len < offset + 20)
    {
        printf("Truncated IPv4 header\n");
        return;
    }
    /* Lower 4 bits of first byte = header length in 4-byte words
    which is 5*4 = 20 bytes */
    uint32_t ihl = packetd_ptr[offset + 0] & 0x0F;
    uint32_t ip_header_len = ihl * 4;
    uint32_t protocol = packetd_ptr[offset + 9];

    /* Print source IP (offset + 12 to +15) */
    printf("  Src IP  : %d.%d.%d.%d\n",
           packetd_ptr[offset + 12], packetd_ptr[offset + 13],
           packetd_ptr[offset + 14], packetd_ptr[offset + 15]);

    /* Print destination IP (offset + 16 to +19) */
    printf("  Dst IP  : %d.%d.%d.%d\n",
           packetd_ptr[offset + 16], packetd_ptr[offset + 17],
           packetd_ptr[offset + 18], packetd_ptr[offset + 19]);

    printf("  Protocol: %d\n", protocol);
    uint32_t l4_offset = offset + ip_header_len;

    if (protocol == 6)
    {
        dissect_tcp(packetd_ptr, packet_len, l4_offset);
    }
    else if (protocol == 17)
    {
        dissect_udp(packetd_ptr, packet_len, l4_offset);
    }
    else if (protocol == 1)
    {
        dissect_icmp(packetd_ptr, packet_len, l4_offset);
    }
    else
    {
        printf("  Unhandled IPv4 protocol: %u\n", protocol);
    }
}

/* Parse IPv6 fixed header, then dispatch to TCP/UDP/ICMPv6.
 * Extension headers are not walked. */
void dissect_ipv6(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset)
{
    if (packet_len < offset + 40)
    {
        printf("Truncated IPv6 header\n");
        return;
    }
    /* Next Header which is protocol is at offset + 6 */
    uint32_t next_header = packetd_ptr[offset + 6];

    /* Hop Limit is at offset + 7 */
    unsigned char hop_limit = packetd_ptr[offset + 7];
    printf("  Src IPv6: ");
    for (uint8_t i = 0; i < 16; i += 2)
    {
        printf("%02x%02x", packetd_ptr[offset + 8 + i],
               packetd_ptr[offset + 9 + i]);

        if (i < 14)
        {
            printf(":");
        }
    }

    printf("\n  Dst IPv6: ");

    for (uint8_t i = 0; i < 16; i += 2)
    {
        printf("%02x%02x", packetd_ptr[offset + 24 + i],
               packetd_ptr[offset + 25 + i]);

        if (i < 14)
        {
            printf(":");
        }
    }
    printf("\n");

    uint16_t l4_offset = offset + 40;
    if (next_header == 6)
    {
        dissect_tcp(packetd_ptr, packet_len, l4_offset);
    }
    else if (next_header == 17)
    {
        dissect_udp(packetd_ptr, packet_len, l4_offset);
    }
    else if (next_header == 58)
    {
        dissect_icmp(packetd_ptr, packet_len, l4_offset);
    }
    else
    {
        printf("  Unhandled IPv6 NextHeader: %u\n", next_header);
    }
    printf("\n  NextHdr: %u\n", next_header);
    printf("  HopLimit: %u\n", hop_limit);
}

/* Parse ICMP / ICMPv6 type and code. */
void dissect_icmp(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset)
{
    if (packet_len < offset + 4)
    {
        printf("truncated ICMP header\n");
        return;
    }

    printf("  ICMP Type: %u  Code: %u\n",
           packetd_ptr[offset + 0], packetd_ptr[offset + 1]);
}

/* Parse ARP request/reply for IPv4 over Ethernet. */
void dissect_arp(const u_char *packetd_ptr,uint32_t packet_len, uint32_t offset)
{
    if (packet_len < offset + 28)
    {
        printf("Truncated ARP packet\n");
        return;
    }
    /* Operation: 1 = request, 2 = reply.
       Located at offset + 6 to +7 inside ARP. */
    uint8_t arp_op = (packetd_ptr[offset + 6] << 8) | packetd_ptr[offset + 7];

    if (arp_op == 1)
    {
        /* REQUEST: "who has target IP? Tell sender IP" */
        printf("  ARP REQUEST: who has %d.%d.%d.%d? Tell %d.%d.%d.%d\n",
               /* Target IP (offset + 24 to +27) */
               packetd_ptr[offset + 24], packetd_ptr[offset + 25],
               packetd_ptr[offset + 26], packetd_ptr[offset + 27],
               /* Sender IP (offset + 14 to +17) */
               packetd_ptr[offset + 14], packetd_ptr[offset + 15],
               packetd_ptr[offset + 16], packetd_ptr[offset + 17]);
    }
    else if (arp_op == 2)
    {
        /* REPLY: "sender IP is at sender MAC" */
        printf("  ARP REPLY: %d.%d.%d.%d is at %02x:%02x:%02x:%02x:%02x:%02x\n",
               /* Sender IP (offset + 14 to +17) */
               packetd_ptr[offset + 14], packetd_ptr[offset + 15],
               packetd_ptr[offset + 16], packetd_ptr[offset + 17],
               /* Sender MAC (offset + 8 to +13) */
               packetd_ptr[offset + 8], packetd_ptr[offset + 9],
               packetd_ptr[offset + 10], packetd_ptr[offset + 11],
               packetd_ptr[offset + 12], packetd_ptr[offset + 13]);
    }
    else
    {
        printf("  ARP: unknown operation %d\n", arp_op);
    }
}

/* Parse TCP: src/dst ports and flag bits. */
void dissect_tcp(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset)
{
    if (packet_len < offset + 20)
    {
        printf("truncated TCP header\n");
        return;
    }
    uint16_t src_port = (packetd_ptr[offset + 0] << 8) | packetd_ptr[offset + 1];
    uint16_t dst_port = (packetd_ptr[offset + 2] << 8) | packetd_ptr[offset + 3];
    uint8_t flags = packetd_ptr[offset + 13];

    printf("  TCP  Src Port: %u  Dst Port: %u  Flags: %s%s%s%s\n",
           src_port, dst_port,
           (flags & 0x02) ? "SYN " : "",
           (flags & 0x10) ? "ACK " : "",
           (flags & 0x01) ? "FIN " : "",
           (flags & 0x04) ? "RST " : "");
}

/* Parse UDP: src/dst ports. */
void dissect_udp(const u_char *packetd_ptr, uint32_t packet_len, uint32_t offset)
{
    if (packet_len < offset + 8)
    {
        printf("truncated UDP header\n");
        return;
    }
    uint16_t src_port = (packetd_ptr[offset + 0] << 8) | packetd_ptr[offset + 1];
    uint16_t dst_port = (packetd_ptr[offset + 2] << 8) | packetd_ptr[offset + 3];

    printf("  UDP  Src Port: %u  Dst Port: %u\n", src_port, dst_port);
}

/* Signal handler — called when user presses Ctrl-C. */
static void on_sigint(int sig)
{
    (void)sig;
    if (g_pcap)
    {
        pcap_breakloop(g_pcap);
    }
}

/* Capture thread — runs pcap_loop. */
static void *capture_thread(void *arg)
{
    (void)arg;
    pcap_loop(g_pcap, -1, call_me, NULL);
    queue_close(&g_queue);
    return NULL;
}



int main(int argc, char **argv)  
{
    char err[PCAP_ERRBUF_SIZE];

    if (argc >= 2)
    {
        /* Read from a pcap file */
        g_pcap = pcap_open_offline(argv[1], err);
        if (!g_pcap)
        {
            fprintf(stderr, "pcap_open_offline: %s\n", err);
            return 1;
        }
        printf("[info] reading from file %s\n\n", argv[1]);
    }
    else
    {
        /*Read from the live data */
        g_pcap = pcap_open_live("eth0", 65535, 1, 100, err);

        if (g_pcap == NULL)
        {
            fprintf(stderr, "pcap_open_live: %s\n", err);
            return 1;
        }
    }

    /* Initialize the queue */
    queue_init(&g_queue);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* Spawn capture thread */
    pthread_t cap_tid;
    if (pthread_create(&cap_tid, NULL, capture_thread, NULL) != 0)
    {
        fprintf(stderr, "pthread_create failed\n");
        pcap_close(g_pcap);
        return 1;
    }
    /* Main thread runs the decoder */
    uint64_t decoded = decoder_loop();

    /* Wait for capture thread to finish */
    pthread_join(cap_tid, NULL);

    /* Print final stats */
    uint64_t pushed = 0, dropped = 0;
    queue_status(&g_queue, &pushed, &dropped);
    fprintf(stderr, "\n[stats] decoded=%lu pushed=%lu dropped=%lu\n",
            (unsigned long)decoded, (unsigned long)pushed, (unsigned long)dropped);

    pcap_close(g_pcap);
    return 0;
}

