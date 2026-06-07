/*
 * ============================================================================
 *  File:        queue.c
 *  Project:     Ethernet Packet Sniffer (libpcap)
 *  Author:      Keerthi Tippanaboina
 *  Created:     November 2025
 *
 *  Description:
 *    Implementation of a bounded thread-safe queue for captured frames.
 *    capture thread pushes frames, decoder thread pops and parses them. 
 *    On overflow, the producer drops the new
 *    frame and increments the drop counter rather than blocking — this
 *    prevents libpcap's kernel buffer from overflowing silently.
 *
 *    Statically allocated, fixed-size circular buffer. One mutex
 *    protects all fields; one condition variable wakes the consumer.
 * ============================================================================
 */

#include "queue.h"
#include <string.h>

/* Initialize the queue: zero all fields, create the mutex and condvar. */ 
void queue_init(queue_t *q)
{
    memset(q, 0, sizeof(*q));

    /*Initialize the mutex*/
    pthread_mutex_init(&q->mutex, NULL);
    /*Initialize the conditional variables */
    pthread_cond_init(&q->not_empty, NULL);
}


/* Capture thread copy a frame into the next free slot. Returns 1 on success, 0 if dropped (queue full). */
uint32_t queue_push(queue_t *q, const struct timeval *ts, uint32_t caplen, uint32_t origlen, const uint8_t *data)
{
    pthread_mutex_lock(&q->mutex);

    /*Drop if queue is full */
    if(q->count == QUEUE_SIZE)
    {
        q->dropped++;
        pthread_mutex_unlock(&q->mutex);
        return 0;
    }

    uint32_t copylen = (caplen>MAX_FRAME)? MAX_FRAME : caplen;

    /* Copy the frame into the tail slot */
    frame_t *slot = &q->slots[q->tail];
    slot->ts      = *ts;
    slot->caplen  = copylen;
    slot->origlen = origlen;
    memcpy(slot->data, data, copylen);

    /* Advance tail (wrap around) and update counters */
    q->tail = (q->tail + 1) % QUEUE_SIZE;
    q->count++;
    q->pushed++;

    /* Wake one waiting decoder thread */
    pthread_cond_signal(&q->not_empty);

    pthread_mutex_unlock(&q->mutex);
    return 1;

}


/* pop the oldest frame. Blocks if empty. Returns 0 if queue is closed and empty. */
uint32_t queue_pop(queue_t *q, frame_t *out)
{
    pthread_mutex_lock(&q->mutex);

    /* Wait until there's a frame, or the queue is closed */
    while(q->count == 0 && !q->closed)
    {
        pthread_cond_wait(&q->not_empty, &q->mutex);
    }

    /* If the queue is closed AND empty, signal end-of-stream */
    if (q->count == 0 && q->closed)
    {
        pthread_mutex_unlock(&q->mutex);
        return 0;
    }

    /* Copy the head slot into the caller's frame */
    *out = q->slots[q->head];

    /* Advance head (wrap around) and update count */
    q->head = (q->head + 1) % QUEUE_SIZE;
    q->count--;

    pthread_mutex_unlock(&q->mutex);
    return 1;

}

/* Mark the queue closed and wake any waiting decoding thread so it can exit. */
void queue_close(queue_t *q)
{
    pthread_mutex_lock(&q->mutex);
    q->closed = 1;
    pthread_cond_broadcast(&q->not_empty);
    pthread_mutex_unlock(&q->mutex);
}

/* Read the queue counters (pushed and dropped). Thread-safe. */
void queue_status(queue_t *q, uint64_t *pushed, uint64_t *dropped)
{
    pthread_mutex_lock(&q->mutex);
    if (pushed)
    {
        *pushed = q->pushed;
    }
    if (dropped)
    {
        *dropped = q->dropped;
    }
    pthread_mutex_unlock(&q->mutex);
}