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

#include <linux/types.h>
#include <ctype.h>
#include "constants.h"

/* Check if given string contains a valid IP address */
int isIPaddr(char* ip)
{
  int a, b, c, d;
  sscanf (ip, "%d.%d.%d.%d", &a, &b, &c, &d);
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255)
    return FALSE;
  return TRUE;
}

/* Print help page */
void usage(char* option, char* progname)
{
  if (option)
    printf("Error specifying %s option\n",option);
  printf("Usage: ");
  printf("\n\t%s -v\n",progname);
  printf("\t%s S myIP\n",progname);
  printf("\t%s M STOP\n",progname);
  printf("\t%s M [ -t type ] [ -d dynamics ] \n\t\t[ -s spoofing ] [ -p packet_size ]\n\t\t[ -P target_port_numbers ] [ -r rate ] \n\t\t-F slavefile -T targetIP\n",progname);
  exit(0);
}

/* Get next token from a string, tokens are divided by space */
void get_token(char* string,char* token, int* pos)
{
  int i,j=0;
  for(i=*pos;i<strlen(string) && isspace(string[i]);i++);
  for(;i<strlen(string) && !isspace(string[i]);i++)
    token[j++] = string[i];
  token[j] = 0;
  *pos = i;
  return;
}

/* Check if given string contains a valid port number */
int isport(char* temp)
{
  int i;
  for (i=0;i<strlen(temp);i++)
    if (!isdigit(temp[i]))
      return FALSE;
  if (atoi(temp)>0 && atoi(temp)<50000)
    return TRUE;
  else
    return FALSE;
}

/* Calculate checksum of the packet */
__u16
cksum (__u16* buf, int nwords)
{
  unsigned long sum;
  for (sum = 0; nwords > 0; nwords--)
    sum += *buf++;
  sum = (sum >> 16) + (sum & 0xffff);
  sum += (sum >> 16);
  return ~sum;
}

/* Get random number in the given range */
int getrandom(int one, int two)
{
  return (one + rand()%(two-one+1));
}







