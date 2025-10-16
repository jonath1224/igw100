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

#include	"KISA_SEED_CBC.h"
#include	"KISA_SHA256.h"

#include	"jslee.h"
#include	"structs.h"

#include "frameBuffer.h"

struct fb_var_screeninfo   vInfo;

int            fbFd = 0;
int            fbSize = 0;
unsigned char  *fbBuf;

int   backcolor, linecolor, fontcolor;

int openFrameBufferDiver(void)
{
   if ((fbFd = open("/dev/fb0", O_RDWR)) < 0) {
      exit(1);
   }

   if (ioctl(fbFd, FBIOGET_VSCREENINFO, &vInfo)) {
      printf("Bad vscreeninfo ioctl \n");
      exit(2);
   }

   fbSize = vInfo.xres*vInfo.yres*(vInfo.bits_per_pixel/8);
   printf("Resolution=%d x %d [%d]\n", vInfo.xres, vInfo.yres, vInfo.bits_per_pixel);

   if ((fbBuf = mmap(0, fbSize, PROT_READ|PROT_WRITE, MAP_SHARED, fbFd, 0)) == (void *) -1){
      printf("Memory map error\n");
      exit(3);
   }

   backcolor = 0xD7DF;
   linecolor = 0xFFE0;
   fontcolor = 0xFFFF;
}

void setColor(int back, int line, int font)
{
   backcolor = back;
   linecolor = line;
   fontcolor = font;
}

void ClearFrameBuffer(int posx, int posy, int sizex, int sizey, int fillcolor)
{
   int            i, j;
   unsigned char  *tmpfB;

   for(i = 0;  i < sizey;  i++)
   {
      tmpfB = fbBuf + (posx + (i + posy) * vInfo.xres) * 2;
      for(j = 0;  j < sizex;  j++)
      {
         *tmpfB++ = fillcolor & 0xFF;
         *tmpfB++ = (fillcolor>>8) & 0xFF;
      }
   }
}

void ClearAllFrameBuffer(int idx)
{
   int            i, j;
   unsigned char  *tmpfB, *backfB;

   #if 0
   tmpfB = fbBuf;
   backfB = background_16;
   for(j = 0;  j < vInfo.yres;  j++)
   for(i = 0;  i < vInfo.xres;  i++)
   {
      *tmpfB++ = *backfB++;
      *tmpfB++ = *backfB++;
   }
   #else
   if(idx == 0)
   {
      tmpfB = fbBuf;
      for(j = 0;  j < vInfo.yres;  j++)
      for(i = 0;  i < vInfo.xres;  i++)
      {
         *tmpfB++ = 0x00;
         *tmpfB++ = 0x00;
      }
   }

   tmpfB = fbBuf;
   for(j = 0;  j < 2;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres) * 2;;
      for(i = 0;  i < vInfo.xres;  i++)
      {
         *tmpfB++ = backcolor & 0xFF;
         *tmpfB++ = (backcolor>>8) & 0xFF;
      }
   }

   for(j = 4;  j < 102;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres + 4) * 2;;
      for(i = 4;  i < vInfo.xres-4;  i++)
      {
         *tmpfB++ = backcolor & 0xFF;
         *tmpfB++ = (backcolor>>8) & 0xFF;
      }
   }

   for(j = 2;  j < 4;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres + 2) * 2;;
      for(i = 2;  i < vInfo.xres-2;  i++)
      {
         *tmpfB++ = 0x00;
         *tmpfB++ = 0x00;
      }
   }

   for(j = 102;  j < 106;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres) * 2 + 4;;
      for(i = 2;  i < vInfo.xres-2;  i++)
      {
         *tmpfB++ = 0x00;
         *tmpfB++ = 0x00;
      }
   }
      
   for(j = 290;  j < 292;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres) * 2 + 4;;
      for(i = 2;  i < vInfo.xres-2;  i++)
      {
         *tmpfB++ = linecolor & 0xFF;
         *tmpfB++ = (linecolor>>8) & 0xFF;
      }
   }

   for(j = 476;  j < 478;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres) * 2 + 4;;
      for(i = 2;  i < vInfo.xres-2;  i++)
      {
         *tmpfB++ = 0x00;
         *tmpfB++ = 0x00;
      }
   }

   for(j = 478;  j < 480;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres) * 2;
      for(i = 0;  i < vInfo.xres;  i++)
      {
         *tmpfB++ = backcolor & 0xFF;
         *tmpfB++ = (backcolor>>8) & 0xFF;
      }
   }

   for(j = 0;  j < 480;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres) * 2;
      for(i = 0;  i < 2;  i++)
      {
         *tmpfB++ = backcolor & 0xFF;
         *tmpfB++ = (backcolor>>8) & 0xFF;
      }
   }

   for(j = 0;  j < 480;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres + 798) * 2;
      for(i = 798;  i < vInfo.xres;  i++)
      {
         *tmpfB++ = backcolor & 0xFF;
         *tmpfB++ = (backcolor>>8) & 0xFF;
      }
   }

   for(j = 2;  j < 101;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres + 399) * 2;
      for(i = 399;  i < 401;  i++)
      {
         *tmpfB++ = 0x00;
         *tmpfB++ = 0x00;
      }
   }

   for(j = 102;  j < 480;  j++)
   {
      tmpfB = fbBuf + (j * vInfo.xres + 399) * 2;
      for(i = 399;  i < 401;  i++)
      {
         *tmpfB++ = linecolor & 0xFF;
         *tmpfB++ = (linecolor>>8) & 0xFF;
      }
   }
   #endif
}


void writeASCStringInFrameBuffer(int startX, int startY, unsigned char *str)
{
   while(*str != '\0')
   {
      writeOneFontInFrameBuffer(startX, startY, *str);
      str++;
      startX += 16;
   }
}

void writeOneFontInFrameBuffer(int startX, int startY, char ch)
{
   int   fontPointer, fontCol;
   int   idx = ch - 32;
   int   fontStartIdx = idx * FONT_SIZE;
   int   fontEndIdx = fontStartIdx + FONT_SIZE;
   int   i, j;

   unsigned char  *tmpfB;

   if(ch < 0x20 || ch >= 0x80)   return;

   for(i = 0;  i < FONT_HEIGHT;  i++)
   {
      tmpfB = fbBuf + (startX + (i + startY) * vInfo.xres) * 2;
      fontCol = (asciiFontTbl[fontStartIdx] << 8) + asciiFontTbl[fontStartIdx+24];
      fontStartIdx += 1;
      for(j = 0;  j < (FONT_WIDTH*8);  j++)
      {
         if(fontCol & (0x8000 >> j))   
            { *tmpfB++ = fontcolor & 0xFF; *tmpfB++ = (fontcolor>>8) & 0xFF; }
         else                          
            { *tmpfB++ = backcolor & 0xFF; *tmpfB++ = (backcolor>>8) & 0xFF; }
      }
   }
}

void writeStringInFrameBuffer(int startX, int startY, int idx)
{
   int   fontPointer, fontCol;
   int   fontStartIdx;
   int   i, j, size;

   unsigned char  *tmpfB;

   size = 0;
   for(i = 0;  i < idx;  i++)    size += stringSizeTbl[i];

   fontStartIdx = size * FONT_HEIGHT;

   for(i = 0;  i < FONT_HEIGHT;  i++)
   {
      tmpfB = fbBuf + (startX + (i + startY) * vInfo.xres) * 2;
      for(size = 0;  size < stringSizeTbl[idx];  size++)
      {
         fontCol = stringFontTbl[fontStartIdx];
         fontStartIdx += 1;
         for(j = 0;  j < 8;  j++)
         {
            if(fontCol & (0x80 >> j))   
               { *tmpfB++ = fontcolor & 0xFF; *tmpfB++ = (fontcolor>>8) & 0xFF; }
            else                          
               { *tmpfB++ = backcolor & 0xFF; *tmpfB++ = (backcolor>>8) & 0xFF; }
         }
      }
   }
}

