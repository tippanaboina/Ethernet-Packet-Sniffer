# Makefile for the Ethernet packet sniffer

CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -g
LDLIBS  = -lpcap -lpthread

SRC     = eth_sniff.c queue.c
OBJ     = $(SRC:.c=.o)
BIN     = sniffer
PCAP    = indoors_02_original.pcap

.PHONY: all clean run runfile

all: $(BIN)

# Build + run on the pcap file
runfile: $(BIN)
	./$(BIN) $(PCAP)

# Build + run live capture
run: $(BIN)
	sudo ./$(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) $(BIN)