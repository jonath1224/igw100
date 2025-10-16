#include	<stdio.h>
#include	<stdlib.h>
#include	<stdint.h>
#include	<unistd.h>
#include	<sys/types.h>
#include	<sys/stat.h>
#include	<netinet/in.h>
#include	<netdb.h>
#include	<sys/select.h>
#include	<sys/socket.h>
#include	<arpa/inet.h>
#include	<string.h>
#include	<errno.h>
#include	<sys/time.h>
#include	<sys/types.h>
#include	<pthread.h>
#include	<stdarg.h>
#include	<termio.h>
#include	<stdlib.h>
#include	<sys/stat.h>
#include	<sys/wait.h>
#include	<fcntl.h>
#include	<signal.h>
#include	<time.h>
#include	<linux/rtc.h>
#include	<sys/ioctl.h>
#include	<math.h>
#include	<getopt.h>
#include	<linux/types.h>
#include	<linux/spi/spidev.h>
#include	<dirent.h>

#include	"KISA_SEED_CBC.h"
#include	"KISA_SHA256.h"

#include	"jslee.h"
#include	"structs.h"

void Clear_tofhFiv(int i, int j, int idx)
{
   int ch;

   tofhFIV[idx][i][j].Process = ' ';
   strcpy(tofhFIV[idx][i][j].Year, "        ");
   tofhFIV[idx][i][j].Count = 0;
   for ( ch = 0; ch < 288; ch++ )
      strncpy(tofhFIV[idx][i][j].Data[ch].Time, "HHMM", 4);
}

void Clear_tofhHaf(int i, int j, int idx)
{
   int ch;

   tofhHAF[idx][i][j].Process = ' ';
   strcpy(tofhHAF[idx][i][j].Year, "        ");
   tofhHAF[idx][i][j].Count = 0;
   for ( ch = 0; ch < 48; ch++ )
      strncpy(tofhHAF[idx][i][j].Data[ch].Time, "HHMM", 4);
}


