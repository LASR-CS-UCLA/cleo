/* RAW socket utility routine:
 * 
 * Write out a UDP header.
 * shadows@whitefang.com
 * Thamer Al-Herbish
 */

#include <stdlib.h>
#include <stdio.h>

#include <sys/types.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <netinet/in_systm.h>
#include <netinet/udp.h>

#include <unistd.h>
#include <strings.h>

void udp_gen(char *packet,unsigned short sport,
	     unsigned short dport,unsigned short length)
{
  struct udphdr *udp;
  udp = (struct udphdr *)packet;

  udp->source = htons(sport);
  udp->dest = htons(dport);
  udp->len = htons(length);
  udp->check = 0;
  
  return;
}
