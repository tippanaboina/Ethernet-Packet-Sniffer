/*
 * ============================================================================
 *  File:        queue.h
 *  Project:     Ethernet Packet Sniffer (libpcap)
 *  Author:      Keerthi Tippanaboina
 *  Created:     November 2025
 *
 *  Description:
 *    Bounded thread-safe queue for captured frames. Statically sized
 *    at compile time via QUEUE_SIZE and MAX_FRAME. Used to decouple
 *    the libpcap capture thread (producer) from the dissector thread
 *    (consumer), so that slow printf in the consumer doesn't cause
 *    kernel-level packet drops.
 * ============================================================================
 */
#ifndef QUEUE_H
#define QUEUE_H

#include <pthread.h>
#include <stdint.h>
#include <sys/time.h>


#define QUEUE_SIZE  65535       /* Max frames the queue can hold */
#define MAX_FRAME   2048       /* Maximum size of the frame */



typedef struct 
{
    struct timeval ts; /* Arrived time of the packet */
    uint32_t caplen;   /* Max libcap allowed value */
    uint32_t origlen;  /* Original lenght of the Ethernet */
    uint8_t  data[MAX_FRAME];   /* Data in the packet */
} frame_t;


/* Thread-safe bounded queue (circular buffer). */
typedef struct 
{
    frame_t slots[QUEUE_SIZE];  /* Array holding the frames */
    uint32_t size;             /* Size of the buffer */
    uint32_t head;
    uint32_t tail;
    uint32_t count;            /* Current number of frames in queue */
    int closed;                /* Set when producer is done */
    pthread_mutex_t mutex;
    pthread_cond_t not_empty;  /* Condition variable for buffer not being empty */
    uint64_t pushed;           /* Stats: total frames added */
    uint64_t dropped;          /* Stats: total frames dropped (queue was full) */
}queue_t;

/* Initialize an empty queue with the given size. Returns 0 on success. */
void queue_init(queue_t *q);

void queue_close(queue_t *q);

uint32_t queue_push(queue_t *q, const struct timeval *ts, uint32_t caplen, uint32_t origlen, const uint8_t *data);

uint32_t queue_pop(queue_t *q, frame_t *out);

void queue_status(queue_t *q, uint64_t *pushed, uint64_t *dropped);

#endif