/* THIS TOOL WAS DESIGNED AND BUILT AT UCLA USING
 * DARPA FUNDING TO SUPPORT RESEARCH INTO 
 * PREVENTION OF NETWORK ATTACKS. THE LICENSEE 
 * PROMISES TO USE THIS TOOL SOLELY FOR THIS
 * PURPOSE. IN PARTICULAR, THE LICENSEE PROMISES
 * NOT TO USE THE TOOL TO PROBE, ATTACK, OR
 * INVESTIGATE ANY MACHINE THAT DOES NOT BELONG 
 * TO HIM. ANY MISUSE OF THIS TOOL IS COMPLETELY
 * THE RESPONSIBILITY OF THE LICENSEE. UCLA AND
 * DARPA HAVE NO RESPONSIBILITY FOR SUCH MISUSE.
 *
 * FURTHER, THE LICENSEE PROMISES NOT TO DISTRIBUTE
 * THIS TOOL BEYOND HIS OWN FACILITY WITHOUT
 * PRIOR PERMISSION FROM UCLA. THE LICENSEE
 * ALSO PROMISES TO TAKE REASONABLE PRECAUTIONS 
 * NOT TO ALLOW THE TOOL TO BE RELEASED ACCIDENTALLY
 * OR AS A RESULT OF A SUCCESSFUL ATTACK ON HIS MACHINES.
 *
 * QUESTIONS OR COMMENTS? PLEASE CONTACT THE AUTHOR:
 *     Jelena Mirkovic (sunshine@cs.ucla.edu)  
 */

#ifndef __CONSTANTS_H
#define __CONSTANTS_H

/* True/false */
#define TRUE  1
#define FALSE 0

/* Maximum number of slaves */
#define MAX_SLAVES  10000

/* Port on which slave listens */
#define SLAVE_PORT  7777

/* Types of dynamics, refer to man page for details */
#define ON      0         /* constant rate attack */
#define ONOFF   1         /* pulsing attack */
#define GON     2         /* increasing rate attack */
#define GONOFF  3         /* gradual pulse attack */

/* Types of packet size */
#define VAR 0

/* Types of spoofing */
#define RANDOM 0 
#define SUBNET 1
#define NONE   2

/* Defaults that will be used if user does not specify
   these parameters in the command */
#define UDP  1            /* percentage of UDP packets */
#define TCP  0            /* percentage of TCP packets */
#define ICMP 0            /* percentage of ICMP packets */
#define PKTSIZE 1000      /* packet size */
#define RATE 10000        /* maximum attack rate */

/* Types of ports */
/* Random is already defined */
#define FIX  1            /* fixed ports */
#define MAX_PORTS 1000    /* maximum number of fixed ports */

/* Buffer size for a packet */
#define BS 65536

/* Largest IPv4 address */
#define MAX_IPv4 4294967294
#define VERSION "1.0"

#endif











