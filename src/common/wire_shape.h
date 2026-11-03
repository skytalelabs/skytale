/*
 * The shape of one encrypted selector, as the host sees it: the number of
 * slots in the ring row and the length of the vector a hop carries. The host
 * seals a vector of VEC_LEN values and reads back a vector of VEC_LEN values;
 * it assigns no meaning to either.
 */
#ifndef SKYTALE_WIRE_SHAPE_H
#define SKYTALE_WIRE_SHAPE_H

/* BFV ring row = ring_dim/2. */
#define RING_SLOTS       4096
/* The vector length every hop carries: both ring rows. A named constant, not
 * a macro: a macro body that is a multiplication is a multiplication at
 * every use site, and each use that widens it to size_t would do the
 * multiplication in int first. */
enum { VEC_LEN = 2 * RING_SLOTS };

#endif /* SKYTALE_WIRE_SHAPE_H */
