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
#include <stdlib.h>
#include <string.h>
#include "constants.h"

int main(int argc, char** argv)
{
  if (argc<2)
    {
      usage(NULL,argv[0]);
      exit(1);
    }
  if (strcmp(argv[1],"S") == 0)
      main_slave(argv[2]);
  else if (strcmp(argv[1],"M") == 0)
    main_master(argc,argv);
  else if (strcmp(argv[1],"-v") == 0)
    {
      printf("cleo version %s\n",VERSION);
      usage(NULL,argv[0]);
    }
  else
    {
      usage(NULL,argv[0]);
      exit(1);
    }
  return 0;
}
