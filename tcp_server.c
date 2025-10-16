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

#define		HR24	1
#define		_XOPEN_SOURCE

typedef enum
{
   EVENT_IDLE = 0,
   DISCON_EVENT,
	TCN2_EVENT,
	SFTP_EVENT,
	TUPG_EVENT,
	TFCR_EVENT,
	REBOOT_EVENT,
	PDUH_EVENT,
} server_event_t;

struct MSG_DATA	{
	char	command[4];
	char	com_code[7];
	char	smoke_stack[3];
	char	total_len[4];
   char  dat[1];
};

typedef struct
{
	server_event_t event;
	char           rdata[4];
} server_cmd_t;

//#define  SERVER_FIFO "/tmp/server_fifo"   /* server recive command -> client send command */

static   time_t   ticks_fr;
static   time_t   ticks_to;
   
uint8_t  PDUType = 0;
char     RecvCode[4];
int      TUPGOKFlag;
   
extern BYTE kecoUserKey[16];
extern BYTE kecoIV[16];
extern BYTE kecoUserKey2[16];
extern BYTE kecoIV2[16];
extern char	tempCom[10];
extern char	tempSmoke[MAX_SS][6];

void  RemoveChar(char *instr, char *outstr, char ch, int len)
{
   int   i, idx;
   char  digit;

   idx = 0;
   for(i = 0;  i < len;  i++)
   {
      digit = instr[i];
      if(digit != ch)   outstr[idx++] = digit;
   }
}

void sendack(int txfd, char txdata)
{
   if (write(txfd, &txdata, 1) < 0)
   {
      printf("SERVER:Sending Error:%d\n", errno);
      return;
   }

   if(txdata == 0x06)      printf("SERVER:ACK sending.\n");
   else if(txdata == 0x15) printf("SERVER:NACK sending.\n");
   else if(txdata == 0x04) printf("SERVER:EOT sending.\n");
}

int makemessage(char *cmd_str, char *txbuff, char *rcode)
{
   char     temp1[34], temp2[20];
   int      i, len, num, idx, ssidx;
   uint16_t crc;
   char     temp3[10], temp4[10], temp5[10], temp6[10];
   uint8_t  svip0, svip1, svip2, svip3;

   struct MSG_DATA   *msgdata = (struct MSG_DATA *) txbuff;

   strncpy(msgdata->command,     cmd_str, 4);
   strncpy(msgdata->com_code,    &ComCode[1], 7);
   strncpy(msgdata->smoke_stack, rcode, 3);

   memset(temp1, 0x0, sizeof(temp1));
   RemoveQutation(ServerIP, temp1, strlen(ServerIP));

   memset(temp3, 0x0, sizeof(temp3));
   memset(temp4, 0x0, sizeof(temp4));
   memset(temp5, 0x0, sizeof(temp5));
   memset(temp6, 0x0, sizeof(temp6));
   sscanf(temp1, "%[^.].%[^.].%[^.].%[^.]", temp3, temp4, temp5, temp6);
   svip0 = atoi(temp3);
   svip1 = atoi(temp4);
   svip2 = atoi(temp5);
   svip3 = atoi(temp6);

   if(strncmp(cmd_str, "TVER", 4) == 0)
   {
      memset(temp1, 0x0, sizeof(temp1));
      memset(temp2, 0x0, sizeof(temp2));
      sprintf(temp2, "%d.%d.%d.%d", svip0, svip1, svip2, svip3);
      //sprintf(temp2, "%03d.%03d.%03d.%03d", svip0, svip1, svip2, svip3);
      memset(temp1, 0, sizeof(temp1));
      sprintf(temp1, "%15s", temp2);
      //RemoveQutation(ServerIP, temp2, strlen(ServerIP));
      //sprintf(temp1, "%15s", temp2);
      printf("Server IP=%s\n", temp1);
      memset(temp2, 0, sizeof(temp2));
      len = SEED_CBC_Encrypt( kecoUserKey, kecoIV, temp1, 15, temp2 );
      for(i = 0;  i < 16;  i++)  msgdata->dat[i] = temp2[i];
      printf("Encrypted Server IP = ");
      for(i = 0;  i < 16;  i++)  printf("0x%02X ", temp2[i]);
      printf("\n");
      memset(temp1, 0, sizeof(temp1));
      SEED_CBC_Decrypt( kecoUserKey, kecoIV, temp2, 16, temp1 );
      printf("Decrypted Server IP = %s\n", temp1);
      //strncpy(&msgdata->dat[0], temp2, 16);

      memset(temp2, 0, sizeof(temp2));
      sprintf(temp2, "%d.%d.%d.%d", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
      memset(temp1, 0, sizeof(temp1));
      sprintf(temp1, "%15s", temp2);
      printf("GW IP=%s\n", temp1);
      memset(temp2, 0, sizeof(temp2));
      len = SEED_CBC_Encrypt( kecoUserKey2, kecoIV2, temp1, 15, temp2 );
      for(i = 0;  i < 16;  i++)  msgdata->dat[i+16] = temp2[i];
      printf("Encrypted GW IP = ");
      for(i = 0;  i < 16;  i++)  printf("0x%02X ", temp2[i]);
      printf("\n");
      memset(temp1, 0, sizeof(temp1));
      SEED_CBC_Decrypt( kecoUserKey, kecoIV, temp2, 16, temp1 );
      printf("Decrypted GW IP = %s\n", temp1);
      //strncpy(&msgdata->dat[16], temp2, 16);
      len = 32;

      strncpy(&msgdata->dat[len], MfgCode, 2);    len += 2;
      if((GW_Type & 0x7F) == 2)
      {
         sprintf(&msgdata->dat[len], "%20s", GWModelT);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersionT); len += 20;
      }
      else if((GW_Type & 0x7F) == 1)
      {
         sprintf(&msgdata->dat[len], "%20s", GWModelM);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersionM); len += 20;
      }
      else
      {
         sprintf(&msgdata->dat[len], "%20s", GWModel);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersion); len += 20;
      }

      //memset(temp1, 0, sizeof(temp1));
      for(i = 0;  i < 32;  i++)   msgdata->dat[len++] = HashCode[i];
      //for(i = 0;  i < 8;  i++)   sprintf(temp1, "%s%04d", temp1, HashCode[i]);
      //for(i = 0;  i < 32;  i++)   temp1[i] = HashCode[i];  //sprintf(temp1, "%s%02x", temp1, HashCode[i]);
      //strncpy(&msgdata->dat[len], temp1, 32);     len += 32;
   }
   else if(strncmp(cmd_str, "TFCR", 4) == 0)
   {
      if(GW_Type >= 0x80)
      {
         ssidx = 0;
         for(i = 0;  i < MAX_SS;  i++)
         {
            if(strcmp(tempSmoke[i], "null") == 0)
               continue;
         
            if(strncmp(rcode, tempSmoke[i], 3) == 0)
            {
               ssidx = i;
               break;
            }
         }

         num = 0;
         len = 2;

         for(i = 0;  i < MAX_CH;  i++)
         {
            if((AdcInfoInt[i].Chimney & (1 << ssidx)) == 0)
               continue;

            if(ChimData[ssidx].CHInfo[i].CType == 0 || ChimData[ssidx].CHInfo[i].CType == 6/*ChkCType6(i) == 0*/)
               continue;
         
            if(strcmp(AdcInfoInt[i].Facility, "\"\"") == 0 || strcmp(AdcInfoInt[i].Facility, "\"null\"") == 0)
               continue;
         
            if(strcmp(AdcInfoInt[i].PFacility[ssidx], "\"\"") == 0 || strcmp(AdcInfoInt[i].PFacility[ssidx], "\"null\"") == 0)
               continue;
         
            strncpy(&msgdata->dat[len  ], &AdcInfoInt[i].Facility [1], 5);
            strncpy(&msgdata->dat[len+5], &AdcInfoInt[i].PFacility[ssidx][1], 5);
            num++;
            len += 10;
         }
         if(strcmp(EInfoInt[ssidx].Facility,  "\"\"") != 0 && strcmp(EInfoInt[ssidx].Facility,  "\"null\"") != 0 &&
            strcmp(EInfoInt[ssidx].PFacility[ssidx], "\"\"") != 0 && strcmp(EInfoInt[ssidx].PFacility[ssidx], "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len  ], &EInfoInt[ssidx].Facility [1], 5);
            strncpy(&msgdata->dat[len+5], &EInfoInt[ssidx].PFacility[ssidx][1], 5);
            num++;
            len += 10;
         }
         if(strcmp(FInfoInt[ssidx].Facility,  "\"\"") != 0 && strcmp(FInfoInt[ssidx].Facility,  "\"null\"") != 0 &&
            strcmp(FInfoInt[ssidx].PFacility[ssidx], "\"\"") != 0 && strcmp(FInfoInt[ssidx].PFacility[ssidx], "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len  ], &FInfoInt[ssidx].Facility [1], 5);
            strncpy(&msgdata->dat[len+5], &FInfoInt[ssidx].PFacility[ssidx][1], 5);
            num++;
            len += 10;
         }
         if(strcmp(PInfoInt[ssidx].Facility,  "\"\"") != 0 && strcmp(PInfoInt[ssidx].Facility,  "\"null\"") != 0 &&
            strcmp(PInfoInt[ssidx].PFacility[ssidx], "\"\"") != 0 && strcmp(PInfoInt[ssidx].PFacility[ssidx], "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len  ], &PInfoInt[ssidx].Facility [1], 5);
            strncpy(&msgdata->dat[len+5], &PInfoInt[ssidx].PFacility[ssidx][1], 5);
            num++;
            len += 10;
         }
      }
      else
      {
         for(i = FirstCH[ssidx];  i < LastCH[ssidx];  i++)
         {
            if(CHInfo[i].CType == 0 || CHInfo[i].CType == 6/*ChkCType6(i) == 0*/)
               continue;

            if(strcmp(AdcInfo[i].Facility, "\"\"") == 0 || strcmp(AdcInfo[i].Facility, "\"null\"") == 0)
               continue;

            if(strcmp(AdcInfo[i].PFacility, "\"\"") == 0 || strcmp(AdcInfo[i].PFacility, "\"null\"") == 0)
               continue;

            strncpy(&msgdata->dat[len  ], &AdcInfo[i].Facility [1], 5);
            strncpy(&msgdata->dat[len+5], &AdcInfo[i].PFacility[1], 5);
            num++;
            len += 10;
         }
         if(strcmp(EInfo[ssidx].Facility,  "\"\"") != 0 && strcmp(EInfo[ssidx].Facility,  "\"null\"") != 0 &&
            strcmp(EInfo[ssidx].PFacility, "\"\"") != 0 && strcmp(EInfo[ssidx].PFacility, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len  ], &EInfo[ssidx].Facility [1], 5);
            strncpy(&msgdata->dat[len+5], &EInfo[ssidx].PFacility[1], 5);
            num++;
            len += 10;
         }
         if(strcmp(FInfo[ssidx].Facility,  "\"\"") != 0 && strcmp(FInfo[ssidx].Facility,  "\"null\"") != 0 &&
            strcmp(FInfo[ssidx].PFacility, "\"\"") != 0 && strcmp(FInfo[ssidx].PFacility, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len  ], &FInfo[ssidx].Facility [1], 5);
            strncpy(&msgdata->dat[len+5], &FInfo[ssidx].PFacility[1], 5);
            num++;
            len += 10;
         }
         if(strcmp(PInfo[ssidx].Facility,  "\"\"") != 0 && strcmp(PInfo[ssidx].Facility,  "\"null\"") != 0 &&
            strcmp(PInfo[ssidx].PFacility, "\"\"") != 0 && strcmp(PInfo[ssidx].PFacility, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len  ], &PInfo[ssidx].Facility [1], 5);
            strncpy(&msgdata->dat[len+5], &PInfo[ssidx].PFacility[1], 5);
            num++;
            len += 10;
         }
      }

      memset(temp1, 0, sizeof(temp1));
      if(num > 99)   to_base36(num, temp1, 2);
      else           sprintf(temp1, "%2d", num);
      strncpy(&msgdata->dat[0], temp1, 2);
   }
   else if(strncmp(cmd_str, "TUPG", 4) == 0)
   {
      memset(temp1, 0x0, sizeof(temp1));
      memset(temp2, 0x0, sizeof(temp2));
      sprintf(temp2, "%d.%d.%d.%d", svip0, svip1, svip2, svip3);
      memset(temp1, 0, sizeof(temp1));
      sprintf(temp1, "%15s", temp2);
      //RemoveQutation(ServerIP, temp2, strlen(ServerIP));
      //sprintf(temp1, "%15s", temp2);
      memset(temp2, 0, sizeof(temp2));
      len = SEED_CBC_Encrypt( kecoUserKey, kecoIV, temp1, 15, temp2 );
      for(i = 0;  i < 16;  i++)  msgdata->dat[i] = temp2[i];
      //strncpy(&msgdata->dat[0], temp2, 16);

      sprintf(temp2, "%03d.%03d.%03d.%03d", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
      //sprintf(temp2, "%d.%d.%d.%d", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
      sprintf(temp1, "%15s", temp2);
      memset(temp2, 0, sizeof(temp2));
      len = SEED_CBC_Encrypt( kecoUserKey, kecoIV, temp1, 15, temp2 );
      for(i = 0;  i < 16;  i++)  msgdata->dat[i+16] = temp2[i];
      //strncpy(&msgdata->dat[16], temp2, 16);
      len = 32;

      strncpy(&msgdata->dat[len], MfgCode, 2);    len += 2;
      if((GW_Type & 0x7F) == 2)
      {
         sprintf(&msgdata->dat[len], "%20s", GWModelT);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersionT); len += 20;
      }
      else if((GW_Type & 0x7F) == 1)
      {
         sprintf(&msgdata->dat[len], "%20s", GWModelM);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersionM); len += 20;
      }
      else
      {
         sprintf(&msgdata->dat[len], "%20s", GWModel);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersion); len += 20;
      }

      for(i = 0;  i < 32;  i++)   msgdata->dat[len++] = HashCode[i];
   }
   else if(strncmp(cmd_str, "TCN2", 4) == 0)
   {
      ssidx = 0;
      for(i = 0;  i < MAX_SS;  i++)
      {
         if(strcmp(tempSmoke[i], "null") == 0)
            continue;

         if(strncmp(rcode, tempSmoke[i], 3) == 0)
         {
            ssidx = i;
            break;
         }
      }

      memset(temp1, 0x0, sizeof(temp1));
      memset(temp2, 0x0, sizeof(temp2));
      sprintf(temp2, "%d.%d.%d.%d", svip0, svip1, svip2, svip3);
      memset(temp1, 0, sizeof(temp1));
      sprintf(temp1, "%15s", temp2);
      //RemoveQutation(ServerIP, temp2, strlen(ServerIP));
      //sprintf(temp1, "%15s", temp2);
      memset(temp2, 0, sizeof(temp2));
      len = SEED_CBC_Encrypt( kecoUserKey, kecoIV, temp1, 15, temp2 );
      for(i = 0;  i < 16;  i++)  msgdata->dat[i] = temp2[i];
      //strncpy(&msgdata->dat[0], temp2, 16);

      sprintf(temp2, "%d.%d.%d.%d", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
      //sprintf(temp2, "%d.%d.%d.%d", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
      sprintf(temp1, "%15s", temp2);
      memset(temp2, 0, sizeof(temp2));
      len = SEED_CBC_Encrypt( kecoUserKey, kecoIV, temp1, 15, temp2 );
      for(i = 0;  i < 16;  i++)  msgdata->dat[i+16] = temp2[i];
      //strncpy(&msgdata->dat[16], temp2, 16);
      len = 32;

      strncpy(&msgdata->dat[len], MfgCode, 2);    len += 2;
      if((GW_Type & 0x7F) == 2)
      {
         sprintf(&msgdata->dat[len], "%20s", GWModelT);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersionT); len += 20;
      }
      else if((GW_Type & 0x7F) == 1)
      {
         sprintf(&msgdata->dat[len], "%20s", GWModelM);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersionM); len += 20;
      }
      else
      {
         sprintf(&msgdata->dat[len], "%20s", GWModel);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersion); len += 20;
      }

      for(i = 0;  i < 32;  i++)   msgdata->dat[len++] = HashCode[i];

      memset(temp1, 0, sizeof(temp1));
      sprintf(temp1, "%10s", PassWD);
      memset(temp2, 0, sizeof(temp2));
      SEED_CBC_Encrypt( kecoUserKey, kecoIV, temp1, 10, temp2 );
      strncpy(&msgdata->dat[len], temp2, 16);         len += 16;

      memset(temp1, 0, sizeof(temp1));
      sprintf(temp1, "%4d", TransTime[ssidx]);
      strncpy(&msgdata->dat[len], temp1, 4);          len += 4;
      msgdata->dat[len] = transmode[ssidx]+'0';              len += 1;

      memset(temp1, 0, sizeof(temp1));
      memset(temp2, 0, sizeof(temp2));
      sprintf(temp1,  "%3d", StartDely[ssidx]);
      sprintf(temp2,  "%3d", StopDely[ssidx]);
      strncpy(&msgdata->dat[len], temp1, 3);          len += 3;
      strncpy(&msgdata->dat[len], temp2, 3);          len += 3;

      idx = len;
      len += 2;

      ssidx = 0;
      for(i = 0;  i < MAX_SS;  i++)
      {
         if(strcmp(tempSmoke[i], "null") == 0)
            continue;

         if(strncmp(rcode, tempSmoke[i], 3) == 0)
         {
            ssidx = i;
            break;
         }
      }

      num = 0;
      if(GW_Type >= 0x80)
      {
         for(i = 0;  i < MAX_CH;  i++)
         {
            if((AdcInfoInt[i].Chimney & (1 << ssidx)) == 0)
               continue;

            if(strcmp(AdcInfoInt[i].Type, "\"\"") == 0 || strcmp(AdcInfoInt[i].Type, "\"null\"") == 0)
               continue;
         
            if(strcmp(AdcInfoInt[i].Facility, "\"\"") == 0 || strcmp(AdcInfoInt[i].Facility, "\"null\"") == 0)
               strncpy(&msgdata->dat[len], "     ", 5);
            else
               strncpy(&msgdata->dat[len], &AdcInfoInt[i].Facility[1], 5);
            len += 5;
            strncpy(&msgdata->dat[len], &AdcInfoInt[i].Type[1], 1);  len++;
         
            num++;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)AdcInfoInt[i].Min/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)AdcInfoInt[i].Max/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)AdcInfoInt[i].Ref/10));
            strncpy(&msgdata->dat[len], temp1, 6);               len += 6;
         }
         if(strcmp(EInfoInt[ssidx].Type, "\"\"") != 0 && strcmp(EInfoInt[ssidx].Type, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len], &EInfoInt[ssidx].Facility[1], 5);
            len += 5;
            strncpy(&msgdata->dat[len], &EInfoInt[ssidx].Type[1], 1);  len++;
         
            num++;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)EInfoInt[ssidx].Min/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)EInfoInt[ssidx].Max/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)EInfoInt[ssidx].Ref/10));
            strncpy(&msgdata->dat[len], temp1, 6);               len += 6;
         }
         if(strcmp(FInfoInt[ssidx].Type, "\"\"") != 0 && strcmp(FInfoInt[ssidx].Type, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len], &FInfoInt[ssidx].Facility[1], 5);
            len += 5;
            strncpy(&msgdata->dat[len], &FInfoInt[ssidx].Type[1], 1);  len++;
         
            num++;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)FInfoInt[ssidx].Min/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)FInfoInt[ssidx].Max/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)FInfoInt[ssidx].Ref/10));
            strncpy(&msgdata->dat[len], temp1, 6);               len += 6;
         }
         if(strcmp(PInfoInt[ssidx].Type, "\"\"") != 0 && strcmp(PInfoInt[ssidx].Type, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len], &PInfoInt[ssidx].Facility[1], 5);
            len += 5;
            strncpy(&msgdata->dat[len], &PInfoInt[ssidx].Type[1], 1);  len++;
         
            num++;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)PInfoInt[ssidx].Min/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)PInfoInt[ssidx].Max/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)PInfoInt[ssidx].Ref/10));
            strncpy(&msgdata->dat[len], temp1, 6);               len += 6;
         }
      }
      else
      {
         for(i = FirstCH[ssidx];  i < LastCH[ssidx];  i++)
         {
            if(strcmp(AdcInfo[i].Type, "\"\"") == 0 || strcmp(AdcInfo[i].Type, "\"null\"") == 0)
               continue;

            if(strcmp(AdcInfo[i].Facility, "\"\"") == 0 || strcmp(AdcInfo[i].Facility, "\"null\"") == 0)
               strncpy(&msgdata->dat[len], "     ", 5);
            else
               strncpy(&msgdata->dat[len], &AdcInfo[i].Facility[1], 5);
            len += 5;
            strncpy(&msgdata->dat[len], &AdcInfo[i].Type[1], 1);  len++;

            num++;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)AdcInfo[i].Min/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)AdcInfo[i].Max/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)AdcInfo[i].Ref/10));
            strncpy(&msgdata->dat[len], temp1, 6);               len += 6;
         }
         if(strcmp(EInfo[ssidx].Type, "\"\"") != 0 && strcmp(EInfo[ssidx].Type, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len], &EInfo[ssidx].Facility[1], 5);
            len += 5;
            strncpy(&msgdata->dat[len], &EInfo[ssidx].Type[1], 1);  len++;

            num++;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)EInfo[ssidx].Min/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)EInfo[ssidx].Max/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)EInfo[ssidx].Ref/10));
            strncpy(&msgdata->dat[len], temp1, 6);               len += 6;
         }
         if(strcmp(FInfo[ssidx].Type, "\"\"") != 0 && strcmp(FInfo[ssidx].Type, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len], &FInfo[ssidx].Facility[1], 5);
            len += 5;
            strncpy(&msgdata->dat[len], &FInfo[ssidx].Type[1], 1);  len++;

            num++;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)FInfo[ssidx].Min/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)FInfo[ssidx].Max/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)FInfo[ssidx].Ref/10));
            strncpy(&msgdata->dat[len], temp1, 6);               len += 6;
         }
         if(strcmp(PInfo[ssidx].Type, "\"\"") != 0 && strcmp(PInfo[ssidx].Type, "\"null\"") != 0)
         {
            strncpy(&msgdata->dat[len], &PInfo[ssidx].Facility[1], 5);
            len += 5;
            strncpy(&msgdata->dat[len], &PInfo[ssidx].Type[1], 1);  len++;

            num++;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)PInfo[ssidx].Min/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)PInfo[ssidx].Max/10));
            strncpy(&msgdata->dat[len], temp1, 6);                len += 6;
            memset(temp1, 0, sizeof(temp1));
            sprintf(temp1, "%6.2f", ((double)PInfo[ssidx].Ref/10));
            strncpy(&msgdata->dat[len], temp1, 6);               len += 6;
         }
      }

      memset(temp1, 0, sizeof(temp1));
      if(num > 99)   to_base36(num, temp1, 2);
      else           sprintf(temp1, "%2d", num);
      strncpy(&msgdata->dat[idx], temp1, 2);
   }
   else
      return;

   printf("Length=%d\n", len);
   len = len + 2 + 18;
   memset(temp1, 0, sizeof(temp1));
   if(len > 9999)    to_base36(len, temp1, 4);
   else              sprintf(temp1, "%4d", len);
   strncpy(msgdata->total_len, temp1, 4);

   crc = crc16(txbuff, len - 2);
   //printf("SERVER:send(%dbytes):%s crc=%x\n", len, txbuff, crc);
   txbuff[len-2] = (char)(crc >> 8);
   txbuff[len-1] = (char)(crc);
   for ( i = 0; i < (len - 2); i++ )
   {
      if(txbuff[i] < 0x80) printf("%c", txbuff[i]);
      else                 printf("0x%2X ", txbuff[i]);
   }
   printf("0x%02X,", txbuff[len - 2]);
   printf("0x%02X",  txbuff[len - 1]);
   printf("\n");

   return len;
}

int makemessage2(char *cmd_str)
{
   char     temp1[34], temp2[20];
   int      i, len, num, idx, ssidx;
   uint16_t crc;
   char     temp3[10], temp4[10], temp5[10], temp6[10];
   uint8_t  svip0, svip1, svip2, svip3;
   char     txbuf[256] = {0};

   struct sockaddr_in   remote_addr;

   int      sockfd;
   int      opt = 1;
   int      retxtime, ret;

   char     ip[16] = {0};
   char     port[6] = {0};


   struct MSG_DATA   *msgdata = (struct MSG_DATA *) txbuf;

   RemoveQutation(ServerIP, ip, strlen(ServerIP));
   sprintf(port, "%d", ServerPort);

   sockfd = socket(AF_INET, SOCK_STREAM, 0);
   if ( sockfd == -1 )
   {
      printf("SERVER-CLIENT:create tcp socket failed, errno = %d\n", errno);
      return 0;
   }

   setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
   memset(&remote_addr, 0, sizeof(remote_addr));
   remote_addr.sin_family = AF_INET;
   remote_addr.sin_addr.s_addr = inet_addr(ip);
   remote_addr.sin_port = htons(atoi(port));

   retxtime = 0;
   while(1)
   {
      if(connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) <  0)
      {
         printf("SERVER-CLIENT:connect to server fail\n");
         close(sockfd);
         usleep(500000);
         if(++retxtime > 100) return 0;
      }
      else
      {
         printf("SERVER-CLIENT:connected to Server_tnoh\n");
         break;
      }
   }

   for(idx = 0;  idx < MAX_SS;  idx++)
   {
      if(strcmp(tempSmoke[idx], "null") == 0)
         continue;

      memset(txbuf, 0, sizeof(txbuf));
      strncpy(msgdata->command,     cmd_str, 4);
      strncpy(msgdata->com_code,    &ComCode[1], 7);
      strncpy(msgdata->smoke_stack, tempSmoke[idx], 3);

      memset(temp1, 0x0, sizeof(temp1));
      RemoveQutation(ServerIP, temp1, strlen(ServerIP));

      memset(temp3, 0x0, sizeof(temp3));
      memset(temp4, 0x0, sizeof(temp4));
      memset(temp5, 0x0, sizeof(temp5));
      memset(temp6, 0x0, sizeof(temp6));
      sscanf(temp1, "%[^.].%[^.].%[^.].%[^.]", temp3, temp4, temp5, temp6);
      svip0 = atoi(temp3);
      svip1 = atoi(temp4);
      svip2 = atoi(temp5);
      svip3 = atoi(temp6);

      memset(temp1, 0x0, sizeof(temp1));
      memset(temp2, 0x0, sizeof(temp2));
      sprintf(temp2, "%d.%d.%d.%d", svip0, svip1, svip2, svip3);
      memset(temp1, 0, sizeof(temp1));
      sprintf(temp1, "%15s", temp2);
      memset(temp2, 0, sizeof(temp2));
      len = SEED_CBC_Encrypt( kecoUserKey, kecoIV, temp1, 15, temp2 );
      for(i = 0;  i < 16;  i++)  msgdata->dat[i] = temp2[i];

      sprintf(temp2, "%03d.%03d.%03d.%03d", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
      sprintf(temp1, "%15s", temp2);
      memset(temp2, 0, sizeof(temp2));
      len = SEED_CBC_Encrypt( kecoUserKey, kecoIV, temp1, 15, temp2 );
      for(i = 0;  i < 16;  i++)  msgdata->dat[i+16] = temp2[i];
      len = 32;

      strncpy(&msgdata->dat[len], MfgCode, 2);    len += 2;
      if((GW_Type & 0x7F) == 2)
      {
         sprintf(&msgdata->dat[len], "%20s", GWModelT);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersionT); len += 20;
      }
      else if((GW_Type & 0x7F) == 1)
      {
         sprintf(&msgdata->dat[len], "%20s", GWModelM);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersionM); len += 20;
      }
      else
      {
         sprintf(&msgdata->dat[len], "%20s", GWModel);   len += 20;
         sprintf(&msgdata->dat[len], "%20s", FWVersion); len += 20;
      }

      for(i = 0;  i < 32;  i++)   msgdata->dat[len++] = HashCode[i];

      printf("Length=%d\n", len);
      len = len + 2 + 18;
      sprintf(temp1, "%4d", len);
      strncpy(msgdata->total_len, temp1, 4);

      ret = send_check_ACKSC(sockfd, txbuf, len);
      if(ret == 2 || ret == 3)
      {
         ret = send_check_ACKSC(sockfd, txbuf, len);
         if(ret == 4)   break;
      }
      else if(ret == 4)    // disconnected by server, stop data sending
      {
         break;
      }
   }

   close(sockfd);

   printf("Event is finished\n");
   system("echo 2 > /root/reboot.txt");
   sprintf(temp1, "/root/gw_copy.sh %d", pid);
   printf("SERVER-CLIENT:temp = %s\n", temp1);
   system(temp1);

   return 0;
}

int send_check_ACK(int sockfd, char *sendbuff, int sendbyte)
{
   int      i, num, result, scnt1, scnt2;
   char     readbuff[128];
   time_t   ticks_send, ticks_ack;
   uint16_t crc;

   crc = crc16(sendbuff, sendbyte - 2);
   sendbuff[sendbyte-2] = (char)(crc >> 8);
   sendbuff[sendbyte-1] = (char)(crc & 0xff);

   printf("SERVER:send_buf = ");
   for ( i = 0; i < (sendbyte - 2); i++ )
   {
      if(sendbuff[i] < 0x80)  printf("%c", sendbuff[i]);
      else                    printf("0x%2X ", sendbuff[i]);
   }
   printf("0x%02X,", sendbuff[sendbyte - 2]);
   printf("0x%02X",  sendbuff[sendbyte - 1]);
   printf("\n");

   for(i = 0;  i < 2;  i++)
   {
      scnt1 = 0; scnt2 = 0;
      while (scnt2 < sendbyte)
      {
         scnt1 = write(sockfd, (sendbuff + scnt2), sendbyte);
         scnt2 += scnt1;
      }

      // 1,st 30초 동안 ACK/NAK를 기다림 시작 ====================
      ticks_send = time(NULL) + TIMEGAP;	// (KST)
      while (1)
      {	// 30초 동안 ACK/NAK를 기다림
         num = recv(sockfd, readbuff, sizeof(readbuff), MSG_DONTWAIT);
         //printf("CLIENTA:num = %d\n", num);
         if ( num == 1 )
         {	// 서버로 부터 수신함
            if ( readbuff[0] == 0x06 )
            {
               printf("SERVER:received ACK\n");
               return 1;
            }
            else if ( readbuff[0] == 0x15 )
            {
               printf("SERVER:received NAK\n");
               return 2;
            }
         }
         else if ( num == 0 )
         {	// 서버와 연결이 끊어짐
            printf("SERVER:disconnected by server\n");
            result = 4;
            return result;
         }

         ticks_ack = time(NULL) + TIMEGAP;	// (KST)
         if ( ticks_ack >= (ticks_send + 30) )
         {
            printf("SERVER:no response from server\n");
            result = 3;
            break;
         }
      }
   }

   return result;
}

int send_check_ACKSC(int sockfd, char *sendbuff, int sendbyte)
{
   int      i, num, result, scnt1, scnt2;
   char     readbuff[128];
   time_t   ticks_send, ticks_ack;
   uint16_t crc;

   crc = crc16(sendbuff, sendbyte - 2);
   sendbuff[sendbyte-2] = (char)(crc >> 8);
   sendbuff[sendbyte-1] = (char)(crc & 0xff);

   printf("SERVER:send_buf = ");
   for ( i = 0; i < (sendbyte - 2); i++ )
   {
      if(sendbuff[i] < 0x80)  printf("%c", sendbuff[i]);
      else                    printf("0x%2X ", sendbuff[i]);
   }
   printf("0x%02X,", sendbuff[sendbyte - 2]);
   printf("0x%02X",  sendbuff[sendbyte - 1]);
   printf("\n");

   for(i = 0;  i < 2;  i++)
   {
      scnt1 = 0; scnt2 = 0;
      while (scnt2 < sendbyte)
      {
         scnt1 = write(sockfd, (sendbuff + scnt2), sendbyte);
         scnt2 += scnt1;
      }

      // 1,st 30초 동안 ACK/NAK를 기다림 시작 ====================
      ticks_send = time(NULL) + TIMEGAP;	// (KST)
      while (1)
      {	// 30초 동안 ACK/NAK를 기다림
         num = recv(sockfd, readbuff, sizeof(readbuff), MSG_DONTWAIT);
         //printf("CLIENTA:num = %d\n", num);
         if ( num == 1 )
         {	// 서버로 부터 수신함
            if ( readbuff[0] == 0x06 )
            {
               printf("SERVER:received ACK\n");
               return 1;
            }
            else if ( readbuff[0] == 0x15 )
            {
               printf("SERVER:received NAK\n");
               return 2;
            }
         }
         else if ( num == 0 )
         {	// 서버와 연결이 끊어짐
            printf("SERVER:disconnected by server\n");
            result = 4;
            return result;
         }

         ticks_ack = time(NULL) + TIMEGAP;	// (KST)
         if ( ticks_ack >= (ticks_send + 30) )
         {
            printf("SERVER:no response from server\n");
            result = 3;
            break;
         }
      }
   }

   return result;
}

int	sendTDUHs(int	openedfd)
{
   struct tm   *lt_sDtTm, *lt_eDtTm;
   time_t      ticks_sDtTm, ticks_eDtTm;

   int         i, j, k, idx, ret;
   int         num, number_item, send_buf_len, tx_result;
   char        send_buf[20480];
   char        read_buf[16];
   char        length[5];
   char        numbers[3];
   char        temp[64] = {0};
   char        datetime[10] = {0};
   FILE        *fp = NULL;
   char        filename[64] = {0};
   char        *lines;
   char        *token;
	
   for(idx = 0;  idx < MAX_SS;  idx++)
   {
      if(strcmp(tempSmoke[idx], "null") == 0)
         continue;

      if(strncmp(RecvCode, tempSmoke[idx], 3) != 0)
         continue;

      ticks_sDtTm = ticks_fr;
      ticks_eDtTm = ticks_to;

      while(1)
      {
         if(PDUType != 2)
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            k = Calc_0_287(lt_sDtTm->tm_hour, lt_sDtTm->tm_min);
            sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday, k);
            printf("SERVER:filename = %s\n", filename);
            fp = fopen(filename, "r");
            if ( fp != NULL )
            {
               lines = fgets(temp, 64, fp);	// 버림
               lines = fgets(temp, 64, fp);
               if (lines != NULL)
               {
                 strncpy(datetime, temp, 10);

                  for ( i = 0; i < MAX_CH; i++ )   memset(&itemS_tduh[i], 0, sizeof(itemS_tduh[i]));
      				i = 0;
                  while (!feof(fp))
                  {
                     lines = fgets(temp, 64, fp);
                     if (lines != NULL)
                     {
                        char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                        char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                        // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                        sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                        strncpy(itemS_tduh[i].sisul_code, temp1, 5);
                        strncpy(itemS_tduh[i].measure_val, temp3, 6);
                        itemS_tduh[i].item_code        = temp4[0];
                        itemS_tduh[i].measure_status   = temp5[0];
                        itemS_tduh[i].run_status       = temp6[0];
                        itemS_tduh[i].pfacility_status = temp7[0];
                        i++;
                     }
                  }
                  number_item = i;
                  fclose(fp);

                  if (number_item >= 1)
                  {
                     memset(&cmmdS_tduh, 0, sizeof(cmmdS_tduh));
                     strncpy(cmmdS_tduh.command, "TDUH", 4);
                     strncpy(cmmdS_tduh.com_code, tempCom, 7);
                     strncpy(cmmdS_tduh.smoke_stack, tempSmoke[idx], 3);

                     send_buf_len = sizeof(cmmdS_tduh) + (number_item * sizeof(itemS_tduh[0])) + 2;
                     if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
                     else                       sprintf(length, "%4d", send_buf_len);
                     strncpy(cmmdS_tduh.total_len, length, 4);

                     strncpy(cmmdS_tduh.fiv_haf, "FIV", 3);
                     strncpy(cmmdS_tduh.measure_time, datetime, 10);

                     if(number_item > 99)       to_base36(number_item, numbers, 2);
                     else                       sprintf(numbers, "%2d", number_item);
                     strncpy(cmmdS_tduh.num_item, numbers, 2);
                     
                     memset(send_buf, 0, sizeof(send_buf));
                     strncpy(send_buf, (char *)&cmmdS_tduh, sizeof(cmmdS_tduh));
                     send_buf_len = sizeof(cmmdS_tduh);
                     
                     for ( i = 0; i < number_item; i++ )
                     {
                        strncpy(&send_buf[send_buf_len], (char *)&itemS_tduh[i], sizeof(itemS_tduh[i]));
                        send_buf_len += sizeof(itemS_tduh[i]);
                     }
                     send_buf_len += 2;

                     ret = send_check_ACK(openedfd, send_buf, send_buf_len);
                     if(ret == 2 || ret == 3)
                     {
                        ret = send_check_ACK(openedfd, send_buf, send_buf_len);
                        if(ret == 4)
                           return -1;
                     }
                     else if(ret == 4)    // disconnected by server, stop data sending
                        return -1;
                  }
               }
               else
               {
                  fclose(fp);
               }
            }
         }

         if(PDUType != 1)
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            if ( lt_sDtTm->tm_min == 0 || lt_sDtTm->tm_min == 30 )
            {
               k = Calc_0_47(lt_sDtTm->tm_hour, lt_sDtTm->tm_min);
               sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday, k);
               printf("SERVER:filename = %s\n", filename);
               fp = fopen(filename, "r");
               if ( fp != NULL )
               {
                  lines = fgets(temp, 64, fp);	// 버림
                  lines = fgets(temp, 64, fp);
                  if (lines != NULL)
                  {
                    strncpy(datetime, temp, 10);

                     for ( i = 0; i < MAX_CH; i++ )   memset(&itemS_tduh[i], 0, sizeof(itemS_tduh[i]));
         				i = 0;
                     while (!feof(fp))
                     {
                        lines = fgets(temp, 64, fp);
                        if (lines != NULL)
                        {
                           char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                           char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                           // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                           sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                           strncpy(itemS_tduh[i].sisul_code, temp1, 5);
                           strncpy(itemS_tduh[i].measure_val, temp3, 6);
                           itemS_tduh[i].item_code        = temp4[0];
                           itemS_tduh[i].measure_status   = temp5[0];
                           itemS_tduh[i].run_status       = temp6[0];
                           itemS_tduh[i].pfacility_status = temp7[0];
                           i++;
                        }
                     }
                     number_item = i;
                     fclose(fp);

                     if (number_item >= 1)
                     {
                        memset(&cmmdS_tduh, 0, sizeof(cmmdS_tduh));
                        strncpy(cmmdS_tduh.command, "TDUH", 4);
                        strncpy(cmmdS_tduh.com_code, tempCom, 7);
                        strncpy(cmmdS_tduh.smoke_stack, tempSmoke[idx], 3);

                        send_buf_len = sizeof(cmmdS_tduh) + (number_item * sizeof(itemS_tduh[0])) + 2;
                        if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
                        else                       sprintf(length, "%4d", send_buf_len);
                        strncpy(cmmdS_tduh.total_len, length, 4);
                        
                        strncpy(cmmdS_tduh.fiv_haf, "HAF", 3);
                        strncpy(cmmdS_tduh.measure_time, datetime, 10);
                        
                        if(number_item > 99)       to_base36(number_item, numbers, 2);
                        else                       sprintf(numbers, "%2d", number_item);
                        strncpy(cmmdS_tduh.num_item, numbers, 2);

                        memset(send_buf, 0, sizeof(send_buf));
                        strncpy(send_buf, (char *)&cmmdS_tduh, sizeof(cmmdS_tduh));
                        send_buf_len = sizeof(cmmdS_tduh);
                        
                        for ( i = 0; i < number_item; i++ )
                        {
                           strncpy(&send_buf[send_buf_len], (char *)&itemS_tduh[i], sizeof(itemS_tduh[i]));
                           send_buf_len += sizeof(itemS_tduh[i]);
                        }
                        send_buf_len += 2;

                        ret = send_check_ACK(openedfd, send_buf, send_buf_len);
                        if(ret == 2 || ret == 3)
                        {
                           ret = send_check_ACK(openedfd, send_buf, send_buf_len);
                           if(ret == 4)
                              return -1;
                        }
                        else if(ret == 4)    // disconnected by server, stop data sending
                           return -1;
                     }
                  }
                  else
                  {
                     fclose(fp);
                  }
               }
            }
         }

         ticks_sDtTm += 300;  // 5분 추가
         if ( ticks_sDtTm > ticks_eDtTm )
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            printf("SERVER:END:%04d-%02d-%02d %02d:%02d:%02d\n", lt_sDtTm->tm_year + 1900, lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday, lt_sDtTm->tm_hour, lt_sDtTm->tm_min, lt_sDtTm->tm_sec);
            break;
         }
      }
	}
   sendack(openedfd, 0x04);
   return 0;
}

void send_tnoh_tofh_tddh(char *rcode)
{
   struct sockaddr_in   remote_addr;

   int      sockfd;
   int      opt = 1;
   int      retxtime;
   char     ip[16] = {0};
   char     port[6] = {0};

   struct tm   *lt_sDtTm, *lt_eDtTm;
   time_t      ticks_sDtTm, ticks_eDtTm;
   time_t      ticks_date, ticks_cur;

   int         i, j, k, idx, ret;
   int         num, number_item, send_buf_len, tx_result;
   char        send_buf[20480];
   char        read_buf[16];
   char        length[5];
   char        numbers[3];
   char        temp[64] = {0};
   char        datetime[10] = {0};
   char        yyyymmdd[8] = {0};
   char        count[3] = {0};
   char        ctdah[3] = {0};
   char        ctofh[3] = {0};
   char        citem[3] = {0};
   FILE        *fp = NULL;
   char        filename[64] = {0};
   char        *lines;
   char        *token;

   RemoveQutation(ServerIP, ip, strlen(ServerIP));
   sprintf(port, "%d", ServerPort);

   sockfd = socket(AF_INET, SOCK_STREAM, 0);
   if ( sockfd == -1 )
   {
      printf("SERVER-CLIENT:create tcp socket failed, errno = %d\n", errno);
      return;
   }

   setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
   memset(&remote_addr, 0, sizeof(remote_addr));
   remote_addr.sin_family = AF_INET;
   remote_addr.sin_addr.s_addr = inet_addr(ip);
   remote_addr.sin_port = htons(atoi(port));

   retxtime = 0;
   while(1)
   {
      if(connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) <  0)
      {
         printf("SERVER-CLIENT:connect to server fail\n");
         close(sockfd);
         usleep(500000);
         if(++retxtime > 100) return;
      }
      else
      {
         printf("SERVER-CLIENT:connected to Server_tnoh\n");
         break;
      }
   }

   for(idx = 0;  idx < MAX_SS;  idx++)
   {
      if(strcmp(tempSmoke[idx], "null") == 0)
         continue;

      if(strncmp(rcode, tempSmoke[idx], 3) != 0)
         continue;

      if(PDUType != 1)
      {
         ticks_sDtTm = ticks_fr;
         ticks_eDtTm = ticks_to;
         while(1)
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            if ( lt_sDtTm->tm_min == 0 || lt_sDtTm->tm_min == 30 )
            {
               k = Calc_0_47(lt_sDtTm->tm_hour, lt_sDtTm->tm_min);
               sprintf(filename, "%s/tnohH/%02d/%02d/%03d.txt", DataPath[idx], lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday, k);
               printf("SERVER-CLIENT:filename = %s\n", filename);
               fp = fopen(filename, "r");
               if ( fp != NULL )
               {
                  lines = fgets(temp, 64, fp);  // 생성코드
                  if (lines != NULL)
                  {
                     lines = fgets(temp, 64, fp);  // 날짜시간
                     if (lines != NULL)
                     {
                        strncpy(datetime, temp, 10);

                        for ( i = 0; i < MAX_CH; i++ )   memset(&itemS_tnoh[i], 0, sizeof(itemS_tnoh[i]));
                        i = 0;
                        while (!feof(fp))
                        {
                           lines = fgets(temp, 64, fp);
                           if (lines != NULL)
                           {
                              char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0}, temp4[10] = {0};

                              // 시설코드, 측정항목, 가동상태, 방지시설정상여부
                              sscanf(temp, "%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4); 

                              if((temp3[0] != '0' && temp3[0] != '6') || temp4[0] != '1')
                              {
                                 strncpy(itemS_tnoh[i].sisul_code, temp1, 5);
                                 itemS_tnoh[i].item_code        = temp2[0];
                                 itemS_tnoh[i].run_status       = temp3[0];
                                 itemS_tnoh[i].pfacility_status = temp4[0];
                                 i++;
                              }
                           }
                        }
                        fclose(fp);
                        number_item = i;

                        if (number_item >= 1)
                        {
                           memset(&cmmdS_tnoh, 0, sizeof(cmmdS_tnoh));
                           strncpy(cmmdS_tnoh.command, "TNOH", 4);
                           strncpy(cmmdS_tnoh.com_code, tempCom, 7);
                           strncpy(cmmdS_tnoh.smoke_stack, tempSmoke[idx], 3);

                           send_buf_len = sizeof(cmmdS_tnoh) + (number_item * sizeof(itemS_tnoh[i])) + 2;
                           if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
                           else                       sprintf(length, "%4d", send_buf_len);
                           strncpy(cmmdS_tnoh.total_len, length, 4);
                           
                           strncpy(cmmdS_tnoh.fiv_haf, "HAF", 3);
                           strncpy(cmmdS_tnoh.measure_time, datetime, 10);
                           
                           if(number_item > 99)       to_base36(number_item, numbers, 2);
                           else                       sprintf(numbers, "%2d", number_item);
                           strncpy(cmmdS_tnoh.num_item, numbers, 2);

                           memset(send_buf, 0, sizeof(send_buf));
                           strncpy(send_buf, (char *)&cmmdS_tnoh, sizeof(cmmdS_tnoh));
                           send_buf_len = sizeof(cmmdS_tnoh);
                           
                           for ( i = 0; i < number_item; i++ )
                           {
                              strncpy(&send_buf[send_buf_len], (char *)&itemS_tnoh[i], sizeof(itemS_tnoh[i]));
                              send_buf_len += sizeof(itemS_tnoh[i]);
                           }
                           send_buf_len += 2;

                           ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                           if(ret == 2 || ret == 3)
                           {
                              ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                              if(ret == 4)
                              {
                                 close(sockfd);
                                 return;
                              }
                           }
                           else if(ret == 4)    // disconnected by server, stop data sending
                           {
                              close(sockfd);
                              return;
                           }
                        }
                     }
                     else
                        fclose(fp);
                  }
                  else
                     fclose(fp);
               }
            }

				ticks_sDtTm += 300;	// 5분 추가
            if ( ticks_sDtTm > ticks_eDtTm )
            {
               lt_sDtTm = localtime(&ticks_sDtTm);
               printf("SERVER-CLIENT:END:TNOH:%04d-%02d-%02d %02d:%02d:%02d\n", lt_sDtTm->tm_year + 1900, lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday, lt_sDtTm->tm_hour, lt_sDtTm->tm_min, lt_sDtTm->tm_sec);
               break;
            }
         }
      }

      {
         time_t      cur_ticks;
         struct tm   *cur_time;

         cur_ticks = time(NULL) + TIMEGAP;
         cur_time = localtime(&cur_ticks);
         i = cur_time->tm_year;
         j = cur_time->tm_mon;
         k = cur_time->tm_mday;

         ticks_sDtTm = ticks_fr;
         ticks_eDtTm = ticks_to;
         printf("Start=%ld, End=%ld\n\n", ticks_sDtTm, ticks_eDtTm);
         lt_sDtTm = localtime(&ticks_sDtTm);
         lt_eDtTm = localtime(&ticks_eDtTm);

         if(i == lt_eDtTm->tm_year && j == lt_eDtTm->tm_mon && k == lt_eDtTm->tm_mday)
         {
            ticks_eDtTm -= ((ticks_eDtTm+32400) % (24*3600));    // 1st tick of day
            ticks_eDtTm--;                               // last tick of previous day

            printf("Start=%ld, End=%ld\n\n", ticks_sDtTm, ticks_eDtTm);
            if(ticks_eDtTm < ticks_sDtTm)
            {
               printf("SERVER-CLIENT:Finish PDUH data request\n");
               continue;
            }
         }

         ticks_sDtTm = ticks_fr;
         //ticks_eDtTm = ticks_to;
      }

      ticks_sDtTm = ticks_fr;
      while(1)
      {
         if(PDUType != 2)
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            ticks_date = (ticks_sDtTm+32400) - ((ticks_sDtTm+32400) % 86400);
            sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[idx], lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday);
            printf("SERVER-CLIENT:filename = %s\n", filename);
            fp = fopen(filename, "r");
            if(fp != NULL)
            {
               lines = fgets(temp, 64, fp);  // 생성코드
               if (lines != NULL)
               {
                  lines = fgets(temp, 64, fp);  // 년월일
                  if (lines != NULL)
                  {
                     strncpy(yyyymmdd, temp, 8);
                     lines = fgets(temp, 64, fp);  // 단절갯수
                     if (lines != NULL)
                     {
                        strncpy(count, temp, 3);
                        memset(&cmmdS_tofh, 0, sizeof(cmmdS_tofh));
                        i = 0;
                        while (!feof(fp))
                        {
                           lines = fgets(temp, 64, fp);
                           if (lines != NULL)
                           {
                              if ( strncmp(temp, "HHMM", 4) != 0 )
                              {
                                 char  temp1[3] = {0}, temp2[3] = {0};

                                 strncpy(temp1, &temp[0], 2);
                                 strncpy(temp2, &temp[2], 2);
                                 ticks_cur = ticks_date + atoi(temp1) * 3600 + atoi(temp2) * 60;
                                 //printf("JONATHAN:Start=%s, End=%s -> %ld\n", temp1, temp2, ticks_cur);
                                 if(ticks_cur >= (ticks_fr+32400) && ticks_cur < (ticks_eDtTm+32400))
                                    strncpy(cmmdS_tofh.time[i++], temp, 4);      // 시분4자리
                              }
                           }
                        }
                        number_item = i;

                        if(number_item > 0)
                        {
                           strncpy(cmmdS_tofh.command, "TOFH", 4);
                           strncpy(cmmdS_tofh.com_code, tempCom, 7);
                           strncpy(cmmdS_tofh.smoke_stack, tempSmoke[idx], 3);

                           send_buf_len = 4 + 7 + 3 + 4 + 3 + 8 + 3 + (number_item * 4) + 2;
                           if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
                           else                       sprintf(length, "%4d", send_buf_len);
                           strncpy(cmmdS_tofh.total_len, length, 4);

                           strncpy(cmmdS_tofh.fiv_haf, "FIV", 3);
                           strncpy(cmmdS_tofh.date, yyyymmdd, 8);
                           sprintf(temp, "%3d", number_item);
                           strncpy(count, temp, 3);
                           strncpy(cmmdS_tofh.num_time, count, 3);
                           
                           memset(send_buf, 0, sizeof(send_buf));
                           strncpy(send_buf, (char *)&cmmdS_tofh, (4 + 7 + 3 + 4 + 3 + 8 + 3 + (number_item * 4) + 0));
                           send_buf_len = (4 + 7 + 3 + 4 + 3 + 8 + 3 + (number_item * 4) + 0);
                           send_buf_len += 2;

                           ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                           if(ret == 2 || ret == 3)
                           {
                              ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                              if(ret == 4)
                              {
                                 fclose(fp);
                                 close(sockfd);
                                 return;
                              }
                           }
                           else if(ret == 4)    // disconnected by server, stop data sending
                           {
                              fclose(fp);
                              close(sockfd);
                              return;
                           }
                        }
                     }
                  }
               }
               fclose(fp);
            }
         }

         if(PDUType != 1)
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            ticks_date = (ticks_sDtTm+32400) - ((ticks_sDtTm+32400) % 86400);
            sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[idx], lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday);
            printf("SERVER-CLIENT:filename = %s\n", filename);
            fp = fopen(filename, "r");
            if(fp != NULL)
            {
               lines = fgets(temp, 64, fp);  // 생성코드
               if (lines != NULL)
               {
                  lines = fgets(temp, 64, fp);  // 년월일
                  if (lines != NULL)
                  {
                     strncpy(yyyymmdd, temp, 8);
                     lines = fgets(temp, 64, fp);  // 단절갯수
                     if (lines != NULL)
                     {
                        strncpy(count, temp, 3);
                        memset(&cmmdS_tofh, 0, sizeof(cmmdS_tofh));
                        i = 0;
                        while (!feof(fp))
                        {
                           lines = fgets(temp, 64, fp);
                           if (lines != NULL)
                           {
                              if ( strncmp(temp, "HHMM", 4) != 0 )
                              {
                                 char  temp1[3] = {0}, temp2[3] = {0};

                                 strncpy(temp1, &temp[0], 2);
                                 strncpy(temp2, &temp[2], 2);
                                 ticks_cur = ticks_date + atoi(temp1) * 3600 + atoi(temp2) * 60;
                                 //printf("JONATHAN:Start=%s, End=%s -> %ld\n", temp1, temp2, ticks_cur);
                                 if(ticks_cur >= (ticks_fr+32400) && ticks_cur < (ticks_eDtTm+32400))
                                    strncpy(cmmdS_tofh.time[i++], temp, 4);      // 시분4자리
                              }
                           }
                        }
                        number_item = i;
         
                        if(number_item > 0)
                        {
                           strncpy(cmmdS_tofh.command, "TOFH", 4);
                           strncpy(cmmdS_tofh.com_code, tempCom, 7);
                           strncpy(cmmdS_tofh.smoke_stack, tempSmoke[idx], 3);

                           send_buf_len = 4 + 7 + 3 + 4 + 3 + 8 + 3 + (number_item * 4) + 2;
                           if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
                           else                       sprintf(length, "%4d", send_buf_len);
                           strncpy(cmmdS_tofh.total_len, length, 4);
                           strncpy(cmmdS_tofh.fiv_haf, "HAF", 3);
                           strncpy(cmmdS_tofh.date, yyyymmdd, 8);
                           sprintf(temp, "%3d", number_item);
                           strncpy(count, temp, 3);
                           strncpy(cmmdS_tofh.num_time, count, 3);
                           
                           memset(send_buf, 0, sizeof(send_buf));
                           strncpy(send_buf, (char *)&cmmdS_tofh, (4 + 7 + 3 + 4 + 3 + 8 + 3 + (number_item * 4) + 0));
                           send_buf_len = (4 + 7 + 3 + 4 + 3 + 8 + 3 + (number_item * 4) + 0);
                           send_buf_len += 2;
            
                           ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                           if(ret == 2 || ret == 3)
                           {
                              ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                              if(ret == 4)
                              {
                                 fclose(fp);
                                 close(sockfd);
                                 return;
                              }
                           }
                           else if(ret == 4)    // disconnected by server, stop data sending
                           {
                              fclose(fp);
                              close(sockfd);
                              return;
                           }
                        }
                     }
                  }
               }
               fclose(fp);
            }
         }

         ticks_sDtTm += (24 * 60 * 60);   // 24시간 추가
         if ( ticks_sDtTm > ticks_eDtTm )
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            printf("SERVER-CLIENT:END:TOFH:%04d-%02d-%02d %02d:%02d:%02d\n", lt_sDtTm->tm_year + 1900, lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday, lt_sDtTm->tm_hour, lt_sDtTm->tm_min, lt_sDtTm->tm_sec);
            break;
         }
      }

      ticks_sDtTm = ticks_fr;
      while(1)
      {
         if(PDUType != 2)
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            sprintf(filename, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[idx], lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday);
            printf("SERVER-CLIENT:filename = %s\n", filename);
            fp = fopen(filename, "r");
            if ( fp != NULL )
            {
               lines = fgets(temp, 64, fp);  // 생성코드
               if (lines != NULL)
               {
                  lines = fgets(temp, 64, fp);  // 마감일기준일자
                  if (lines != NULL)
                  {
                     strncpy(yyyymmdd, temp, 8);
                     lines = fgets(temp, 64, fp);  // 일자료건수
                     if (lines != NULL)
                     {
                        strncpy(count, temp, 3);
                        lines = fgets(temp, 64, fp);  // TDAH건수
                        if (lines != NULL)
                        {
                           strncpy(ctdah, temp, 3);
                           lines = fgets(temp, 64, fp);  // TOFH건수
                           if (lines != NULL)
                           {
                              strncpy(ctofh, temp, 3);
                              lines = fgets(temp, 64, fp);  // 항목수
                              if (lines != NULL)
                              {
                                 strncpy(citem, temp, 2);
                                 for ( i = 0; i < MAX_CH; i++ )   memset(&itemS_tddh[i], 0, sizeof(itemS_tddh[i]));
                                 i = 0;
                                 while (!feof(fp))
                                 {
                                    lines = fgets(temp, 64, fp);
                                    if (lines != NULL)
                                    {
                                       char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                                       char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                                       // 시설코드, 측정항목, 정상건수, 비정상건수, 통신불량건수, 전원단절건수, 점검중건수
                                       sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                                       strncpy(itemS_tddh[i].Fcode, temp1, 5);
                                       itemS_tddh[i].Icode = temp2[0];
                                       strncpy(itemS_tddh[i].normal,  temp3, 3);
                                       strncpy(itemS_tddh[i].abnorm,  temp4, 3);
                                       strncpy(itemS_tddh[i].commerr, temp5, 3);
                                       strncpy(itemS_tddh[i].pwrfail, temp6, 3);
                                       strncpy(itemS_tddh[i].check,   temp7, 3);
                                       i++;
                                    }
                                 }
                                 number_item = i;

                                 memset(&cmmdS_tddh, 0, sizeof(cmmdS_tddh));
                                 strncpy(cmmdS_tddh.command, "TDDH", 4);
                                 strncpy(cmmdS_tddh.com_code, tempCom, 7);
                                 strncpy(cmmdS_tddh.smoke_stack, tempSmoke[idx], 3);

                                 send_buf_len = 4 + 7 + 3 + 4 + 3 + 8 + 3 + 3 + 3 + 2 + (number_item * 21) + 2;
                                 if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
                                 else                       sprintf(length, "%4d", send_buf_len);
                                 strncpy(cmmdS_tddh.total_len, length, 4);

                                 strncpy(cmmdS_tddh.fiv_haf, "FIV", 3);
                                 strncpy(cmmdS_tddh.date, yyyymmdd, 8);
                                 strncpy(cmmdS_tddh.num_daily, count, 3);
                                 strncpy(cmmdS_tddh.num_tdah, ctdah, 3);
                                 strncpy(cmmdS_tddh.num_tofh, ctofh, 3);
                                 if(number_item > 99)       to_base36(number_item, citem, 2);
                                 else                       sprintf(citem, "%2d", number_item);
                                 strncpy(cmmdS_tddh.num_item, citem, 2);
                                 
                                 memset(send_buf, 0, sizeof(send_buf));
                                 strncpy(send_buf, (char *)&cmmdS_tddh, (4 + 7 + 3 + 4 + 3 + 8 + 3 + 3 + 3 + 2 + 0));
                                 send_buf_len = (4 + 7 + 3 + 4 + 3 + 8 + 3 + 3 + 3 + 2 + 0);
                                 
                                 for ( i = 0; i < number_item; i++ )
                                 {
                                    strncpy(&send_buf[send_buf_len], (char *)&itemS_tddh[i], sizeof(itemS_tddh[i]));
                                    send_buf_len += sizeof(itemS_tddh[i]);
                                 }
                                 send_buf_len += 2;

                                 ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                                 if(ret == 2 || ret == 3)
                                 {
                                    ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                                    if(ret == 4)
                                    {
                                       fclose(fp);
                                       close(sockfd);
                                       return;
                                    }
                                 }
                                 else if(ret == 4)    // disconnected by server, stop data sending
                                 {
                                    fclose(fp);
                                    close(sockfd);
                                    return;
                                 }
                              }
                           }
                        }
                     }
                  }
               }
               fclose(fp);
            }
         }

         if(PDUType != 1)
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            sprintf(filename, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[idx], lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday);
            printf("SERVER-CLIENT:filename = %s\n", filename);
            fp = fopen(filename, "r");
            if ( fp != NULL )
            {
               lines = fgets(temp, 64, fp);  // 생성코드
               if (lines != NULL)
               {
                  lines = fgets(temp, 64, fp);  // 마감일기준일자
                  if (lines != NULL)
                  {
                     strncpy(yyyymmdd, temp, 8);
                     lines = fgets(temp, 64, fp);  // 일자료건수
                     if (lines != NULL)
                     {
                        strncpy(count, temp, 3);
                        lines = fgets(temp, 64, fp);  // TDAH건수
                        if (lines != NULL)
                        {
                           strncpy(ctdah, temp, 3);
                           lines = fgets(temp, 64, fp);  // TOFH건수
                           if (lines != NULL)
                           {
                              strncpy(ctofh, temp, 3);
                              lines = fgets(temp, 64, fp);  // 항목수
                              if (lines != NULL)
                              {
                                 strncpy(citem, temp, 2);
                                 for ( i = 0; i < MAX_CH; i++ )   memset(&itemS_tddh[i], 0, sizeof(itemS_tddh[i]));
                                 i = 0;
                                 while (!feof(fp))
                                 {
                                    lines = fgets(temp, 64, fp);
                                    if (lines != NULL)
                                    {
                                       char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                                       char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                                       // 시설코드, 측정항목, 정상건수, 비정상건수, 통신불량건수, 전원단절건수, 점검중건수
                                       sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                                       strncpy(itemS_tddh[i].Fcode, temp1, 5);
                                       itemS_tddh[i].Icode = temp2[0];
                                       strncpy(itemS_tddh[i].normal,  temp3, 3);
                                       strncpy(itemS_tddh[i].abnorm,  temp4, 3);
                                       strncpy(itemS_tddh[i].commerr, temp5, 3);
                                       strncpy(itemS_tddh[i].pwrfail, temp6, 3);
                                       strncpy(itemS_tddh[i].check,   temp7, 3);
                                       i++;
                                    }
                                 }
                                 number_item = i;
         
                                 memset(&cmmdS_tddh, 0, sizeof(cmmdS_tddh));
                                 strncpy(cmmdS_tddh.command, "TDDH", 4);
                                 strncpy(cmmdS_tddh.com_code, tempCom, 7);
                                 strncpy(cmmdS_tddh.smoke_stack, tempSmoke[idx], 3);

                                 send_buf_len = 4 + 7 + 3 + 4 + 3 + 8 + 3 + 3 + 3 + 2 + (number_item * 21) + 2;
                                 if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
                                 else                       sprintf(length, "%4d", send_buf_len);
                                 strncpy(cmmdS_tddh.total_len, length, 4);

                                 strncpy(cmmdS_tddh.fiv_haf, "HAF", 3);
                                 strncpy(cmmdS_tddh.date, yyyymmdd, 8);
                                 strncpy(cmmdS_tddh.num_daily, count, 3);
                                 strncpy(cmmdS_tddh.num_tdah, ctdah, 3);
                                 strncpy(cmmdS_tddh.num_tofh, ctofh, 3);
                                 if(number_item > 99)       to_base36(number_item, citem, 2);
                                 else                       sprintf(citem, "%2d", number_item);
                                 strncpy(cmmdS_tddh.num_item, citem, 2);
                                 
                                 memset(send_buf, 0, sizeof(send_buf));
                                 strncpy(send_buf, (char *)&cmmdS_tddh, (4 + 7 + 3 + 4 + 3 + 8 + 3 + 3 + 3 + 2 + 0));
                                 send_buf_len = (4 + 7 + 3 + 4 + 3 + 8 + 3 + 3 + 3 + 2 + 0);
                                 
                                 for ( i = 0; i < number_item; i++ )
                                 {
                                    strncpy(&send_buf[send_buf_len], (char *)&itemS_tddh[i], sizeof(itemS_tddh[i]));
                                    send_buf_len += sizeof(itemS_tddh[i]);
                                 }
                                 send_buf_len += 2;

                                 ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                                 if(ret == 2 || ret == 3)
                                 {
                                    ret = send_check_ACKSC(sockfd, send_buf, send_buf_len);
                                    if(ret == 4)
                                    {
                                       fclose(fp);
                                       close(sockfd);
                                       return;
                                    }
                                 }
                                 else if(ret == 4)    // disconnected by server, stop data sending
                                 {
                                    fclose(fp);
                                    close(sockfd);
                                    return;
                                 }
                              }
                           }
                        }
                     }
                  }
               }
               fclose(fp);
            }
         }

         ticks_sDtTm += (24 * 60 * 60);   // 24시간 추가
         if ( ticks_sDtTm > ticks_eDtTm )
         {
            lt_sDtTm = localtime(&ticks_sDtTm);
            printf("SERVER-CLIENT:END:TDDH:%04d-%02d-%02d %02d:%02d:%02d\n", lt_sDtTm->tm_year + 1900, lt_sDtTm->tm_mon + 1, lt_sDtTm->tm_mday, lt_sDtTm->tm_hour, lt_sDtTm->tm_min, lt_sDtTm->tm_sec);
            break;
         }
      }
   }
   close(sockfd);
}


uint8_t	AsctoMsb(char data)
{
	uint8_t	ret;
	
	switch (data)
	{
		case '0':
			ret = 0x00;
			break;
		case '1':
			ret = 0x10;
			break;
		case '2':
			ret = 0x20;
			break;
		case '3':
			ret = 0x30;
			break;
		case '4':
			ret = 0x40;
			break;
		case '5':
			ret = 0x50;
			break;
		case '6':
			ret = 0x60;
			break;
		case '7':
			ret = 0x70;
			break;
		case '8':
			ret = 0x80;
			break;
		case '9':
			ret = 0x90;
			break;
		case 'A':
		case 'a':
			ret = 0xa0;
			break;
		case 'B':
		case 'b':
			ret = 0xb0;
			break;
		case 'C':
		case 'c':
			ret = 0xc0;
			break;
		case 'D':
		case 'd':
			ret = 0xd0;
			break;
		case 'E':
		case 'e':
			ret = 0xe0;
			break;
		case 'F':
		case 'f':
			ret = 0xf0;
			break;
		default:
			ret = 0x00;
			break;
	}

	return ret;
}

uint8_t	AsctoLsb(char data)
{
	uint8_t	ret;
	
	switch (data)
	{
		case '0':
			ret = 0x00;
			break;
		case '1':
			ret = 0x01;
			break;
		case '2':
			ret = 0x02;
			break;
		case '3':
			ret = 0x03;
			break;
		case '4':
			ret = 0x04;
			break;
		case '5':
			ret = 0x05;
			break;
		case '6':
			ret = 0x06;
			break;
		case '7':
			ret = 0x07;
			break;
		case '8':
			ret = 0x08;
			break;
		case '9':
			ret = 0x09;
			break;
		case 'A':
		case 'a':
			ret = 0x0a;
			break;
		case 'B':
		case 'b':
			ret = 0x0b;
			break;
		case 'C':
		case 'c':
			ret = 0x0c;
			break;
		case 'D':
		case 'd':
			ret = 0x0d;
			break;
		case 'E':
		case 'e':
			ret = 0x0e;
			break;
		case 'F':
		case 'f':
			ret = 0x0f;
			break;
		default:
			ret = 0x00;
			break;
	}

	return ret;
}

void daily_processSN(time_t ticks_daily)
{
   struct tm  *lt_daily;
   struct tm  cur_time;
   uint16_t   dstate = 0;

   uint16_t   daily_total;         // 일자료건수(TDAH건수 + TOFH건수)
   uint16_t   daily_tdah;          // TDAH건수
   uint16_t   daily_tofh;          // TOFH건수
   uint16_t   daily_count;         // 항목수
   uint16_t   count[MAX_CH][5];	   // 항목(채널)별 자료상태통계

   uint16_t   daily5ptr = 0;
   uint16_t   daily30ptr = 0;

   uint16_t          ch, i, j, k, idx;
   uint16_t          total[MAX_CH];
	
   REPORTDATA        *ptr_data;

   FILE              *fp = NULL;
   char              filename[64] = {0};
   char              temp[64] = {0};
   char              buff[16] = {0};
   char              *lines;
   char              *token;

   lt_daily = localtime(&ticks_daily);
   printf("SERVER:(RCVD):%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_daily->tm_year + 1900 - 2000, lt_daily->tm_mon + 1, lt_daily->tm_mday, lt_daily->tm_hour, lt_daily->tm_min, lt_daily->tm_sec);
   ticks_daily -= (24 * 60 * 60);
   lt_daily = localtime(&ticks_daily);
   cur_time.tm_year = lt_daily->tm_year;
   cur_time.tm_mon  = lt_daily->tm_mon;
   cur_time.tm_mday = lt_daily->tm_mday;
   cur_time.tm_hour = lt_daily->tm_hour;
   cur_time.tm_min  = lt_daily->tm_min;
   cur_time.tm_sec  = lt_daily->tm_sec;
   printf("SERVER:(BACK):%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_daily->tm_year + 1900 - 2000, lt_daily->tm_mon + 1, lt_daily->tm_mday, lt_daily->tm_hour, lt_daily->tm_min, lt_daily->tm_sec);

   for(idx = 0;  idx < MAX_SS;  idx++)
   {
      if(strcmp(tempSmoke[idx], "null") == 0)
         continue;

      daily_total = 0;
      daily_tdah = 0;
      daily_tofh = 0;
      for ( ch = 0; ch < MAX_CH; ch++ )
      {
         for ( i = 0; i < 5; i++ )
         {
            count[ch][i] = 0;
         }
      }
      daily5ptr = 0;

      for(daily5ptr = 0;  daily5ptr < 288;  daily5ptr++)
      {
         sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday, daily5ptr);
         fp = fopen(filename, "r");
         if ( fp != NULL )
         {
            lines = fgets(temp, 64, fp);  // 생성코드
            if (lines != NULL)
            {
               if ( temp[0] >= '0' && temp[0] <= '5' )      { daily_tdah++; daily_total++; }
               else if ( temp[0] >= 'A' && temp[0] <= 'F' ) { daily_tofh++; daily_total++; }
               //else                                         { daily_total++; }

               lines = fgets(temp, 64, fp);  // YYMMDDhhmm
               if (lines != NULL)
               {
                  ch = 0;
                  while (!feof(fp))
                  {
                     lines = fgets(temp, 64, fp);  // Fcode, Pcode, Mvalue, Icode, Dstate, Rstate, Pstate
                     if (lines != NULL)
                     {
                        char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                        char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                        // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                        sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                        strncpy(daily5min[ch].Fcode, temp1, 5);   // 시설코드
                        daily5min[ch].Icode = temp4[0];           // 측정항목

                        if ( temp5[0] == '0' )        count[ch][0] += 1;   // 정상
                        else if ( temp5[0] == '1' )   count[ch][1] += 1;   // 비정상범위
                        else if ( temp5[0] == '2' )   count[ch][2] += 1;   // 통신불량
                        else if ( temp5[0] == '4' )   count[ch][3] += 1;   // 전원단절
                        else if ( temp5[0] == '8' )   count[ch][4] += 1;   // 점검중
                        ch++;
                     }
         			}
         		}
         	}
            fclose(fp);
         }
      }

      k = ch;
      for ( j = 0; j < k; j++ )
      {
         total[j] = 0;
         for ( i = 0; i < 5; i++ )
         {
            total[j] += count[j][i];
         }
      }

      daily_count = 0;
      for ( ch = 0; ch < k; ch++ )
      {
         if ( daily5min[ch].Fcode[0] == 'E' || daily5min[ch].Fcode[0] == 'F' || daily5min[ch].Fcode[0] == 'P' )
         {
            daily_count++;
         }
      }
      printf("SERVER:daily_count = %d\n", daily_count);
						
      sprintf(filename, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday);
      fp = fopen(filename, "w");
      if ( fp != NULL )
      {
         fputs("0\n", fp);    // 생성코드
         sprintf(temp, "%04d%02d%02d\n", cur_time.tm_year + 1900, cur_time.tm_mon + 1, cur_time.tm_mday);
         fputs(temp, fp);     // YYYYMMDD(마감기준일)
         sprintf(temp, "%3d\n", daily_total);
         fputs(temp, fp);     // 일자료건수
         sprintf(temp, "%3d\n", daily_tdah);
         fputs(temp, fp);     // TDAH건수
         sprintf(temp, "%3d\n", daily_tofh);
         fputs(temp, fp);     // TOFH건수
         sprintf(temp, "%2d\n", daily_count);
         fputs(temp, fp);     // 항목수

         for ( ch = 0; ch < k; ch++ )
         {
            if ( daily5min[ch].Fcode[0] == 'E' || daily5min[ch].Fcode[0] == 'F' || daily5min[ch].Fcode[0] == 'P' )
            {
               memset(temp, 0, sizeof(temp));
               strncpy(&temp[ 0], daily5min[ch].Fcode, 5);
               temp[ 5] = ',';
               temp[ 6] = daily5min[ch].Icode;
               temp[ 7] = ',';
               sprintf(buff, "%3d,", count[ch][0]);
               strncpy(&temp[ 8], buff, 4);

               sprintf(buff, "%3d,", count[ch][1]);
               strncpy(&temp[ 12], buff, 4);

               sprintf(buff, "%3d,", count[ch][2]);
               strncpy(&temp[ 16], buff, 4);

               sprintf(buff, "%3d,", count[ch][3]);
               strncpy(&temp[ 20], buff, 4);

               sprintf(buff, "%3d\n", count[ch][4]);
               strncpy(&temp[ 24], buff, 4);
               printf("SERVER:ch = %d, temp = %s", ch, temp);
               fputs(temp, fp); // 시설코드, 측정항목, 정상건수, 비정상범위건수, 통신불량건수, 전원단절건수, 점검중건수
            }
         }
         fclose(fp);
      }

      daily_total = 0;
      daily_tdah = 0;
      daily_tofh = 0;
      for ( ch = 0; ch < MAX_CH; ch++ )
      {
         for ( i = 0; i < 5; i++ )
         {
            count[ch][i] = 0;
         }
      }

      for(daily30ptr = 0;  daily30ptr < 48;  daily30ptr++)
      {
         sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday, daily30ptr);
         //printf("HAF File=%s\n", filename);
         fp = fopen(filename, "r");
         if ( fp != NULL )
         {
            lines = fgets(temp, 64, fp);	// 생성코드
            if (lines != NULL)
            {
               if ( temp[0] >= '0' && temp[0] <= '5' )      { daily_tdah++; daily_total++; }
               else if ( temp[0] >= 'A' && temp[0] <= 'F' ) { daily_tofh++; daily_total++; }
               //else                                         { daily_total++; }

               lines = fgets(temp, 64, fp);	// YYMMDDhhmm
               if (lines != NULL)
               {
                  ch = 0;
                  while (!feof(fp))
                  {
                     lines = fgets(temp, 64, fp);  // Fcode, Pcode, Mvalue, Icode, Dstate, Rstate, Pstate
                     if (lines != NULL)
                     {
                        char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                        char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                        // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                        sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                        strncpy(daily30min[ch].Fcode, temp1, 5);           // 시설코드
                        daily30min[ch].Icode = temp4[0];                   // 측정항목
                        //printf("DATA:%s\n", temp);

                        if ( temp5[0] == '0' )        count[ch][0] += 1;   // 정상
                        else if ( temp5[0] == '1' )   count[ch][1] += 1;   // 비정상범위
                        else if ( temp5[0] == '2' )   count[ch][2] += 1;   // 통신불량
                        else if ( temp5[0] == '4' )   count[ch][3] += 1;   // 전원단절
                        else if ( temp5[0] == '8' )   count[ch][4] += 1;   // 점검중
                        ch++;
                     }
      				}
      			}
            }
            fclose(fp);
         }
      }

      k = ch;
      for ( j = 0; j < k; j++ )
      {
         total[j] = 0;
         for ( i = 0; i < 5; i++ )
         {
            total[j] += count[j][i];
         }
      }

      daily_count = 0;
      for ( ch = 0; ch < k; ch++ )
      {
         if ( daily30min[ch].Fcode[0] == 'E' || daily30min[ch].Fcode[0] == 'F' || daily30min[ch].Fcode[0] == 'P' )
         {
            daily_count++;
         }
      }
      printf("DAILY:daily_count = %d\n", daily_count);
						

      sprintf(filename, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday);
      fp = fopen(filename, "w");
      if ( fp != NULL )
      {
         fputs("0\n", fp);	// 생성코드
         sprintf(temp, "%04d%02d%02d\n", cur_time.tm_year + 1900, cur_time.tm_mon + 1, cur_time.tm_mday);
         fputs(temp, fp);	// YYYYMMDD(마감기준일)
         sprintf(temp, "%3d\n", daily_total);
         fputs(temp, fp);	// 일자료건수
         sprintf(temp, "%3d\n", daily_tdah);
         fputs(temp, fp);	// TDAH건수
         sprintf(temp, "%3d\n", daily_tofh);
         fputs(temp, fp);	// TOFH건수
         sprintf(temp, "%2d\n", daily_count);
         fputs(temp, fp);	// 항목수
         for ( ch = 0; ch < k; ch++ )
         {
            if ( daily30min[ch].Fcode[0] == 'E' || daily30min[ch].Fcode[0] == 'F' || daily30min[ch].Fcode[0] == 'P' )
            {
               memset(temp, 0, sizeof(temp));
               strncpy(&temp[ 0], daily30min[ch].Fcode, 5);
               temp[ 5] = ',';
               temp[ 6] = daily30min[ch].Icode;
               temp[ 7] = ',';
               sprintf(buff, "%3d,", count[ch][0]);
               strncpy(&temp[ 8], buff, 4);

               sprintf(buff, "%3d,", count[ch][1]);
               strncpy(&temp[ 12], buff, 4);

               sprintf(buff, "%3d,", count[ch][2]);
               strncpy(&temp[ 16], buff, 4);

               sprintf(buff, "%3d,", count[ch][3]);
               strncpy(&temp[ 20], buff, 4);

               sprintf(buff, "%3d\n", count[ch][4]);
               strncpy(&temp[ 24], buff, 4);
               printf("DAILY:ch = %d, temp = %s", ch, temp);
               fputs(temp, fp); // 시설코드, 측정항목, 정상건수, 비정상범위건수, 통신불량건수, 전원단절건수, 점검중건수
            }
         }
         fclose(fp);
      }
   }
}

void daily_processS(time_t ticks_daily)
{
   struct tm  *lt_daily;
   struct tm  cur_time;
   uint16_t   dstate = 0;

   uint16_t   daily_total;         // 일자료건수(TDAH건수 + TOFH건수)
   uint16_t   daily_tdah;          // TDAH건수
   uint16_t   daily_tofh;          // TOFH건수
   uint16_t   daily_count;         // 항목수
   uint16_t   count[MAX_CH][5];	   // 항목(채널)별 자료상태통계

   uint16_t   daily5ptr = 0;
   uint16_t   daily30ptr = 0;

   uint16_t          ch, i, j, k, idx;
   uint16_t          total[MAX_CH];
	
   REPORTDATA        *ptr_data;

   FILE              *fp = NULL;
   char              filename[64] = {0};
   char              temp[64] = {0};
   char              buff[16] = {0};
   char              *lines;
   char              *token;

   if(GW_Type >= 0x80)
   {
      daily_processSN( ticks_daily );
      return;
   }

   lt_daily = localtime(&ticks_daily);
   printf("SERVER:(RCVD):%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_daily->tm_year + 1900 - 2000, lt_daily->tm_mon + 1, lt_daily->tm_mday, lt_daily->tm_hour, lt_daily->tm_min, lt_daily->tm_sec);
   ticks_daily -= (24 * 60 * 60);
   lt_daily = localtime(&ticks_daily);
   cur_time.tm_year = lt_daily->tm_year;
   cur_time.tm_mon  = lt_daily->tm_mon;
   cur_time.tm_mday = lt_daily->tm_mday;
   cur_time.tm_hour = lt_daily->tm_hour;
   cur_time.tm_min  = lt_daily->tm_min;
   cur_time.tm_sec  = lt_daily->tm_sec;
   printf("SERVER:(BACK):%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_daily->tm_year + 1900 - 2000, lt_daily->tm_mon + 1, lt_daily->tm_mday, lt_daily->tm_hour, lt_daily->tm_min, lt_daily->tm_sec);

   for(idx = 0;  idx < MAX_SS;  idx++)
   {
      if(strcmp(tempSmoke[idx], "null") == 0)
         continue;

      daily_total = 0;
      daily_tdah = 0;
      daily_tofh = 0;
      for ( ch = 0; ch < MAX_CH; ch++ )
      {
         for ( i = 0; i < 5; i++ )
         {
            count[ch][i] = 0;
         }
      }
      daily5ptr = 0;

      for(daily5ptr = 0;  daily5ptr < 288;  daily5ptr++)
      {
         sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday, daily5ptr);
         fp = fopen(filename, "r");
         if ( fp != NULL )
         {
            lines = fgets(temp, 64, fp);  // 생성코드
            if (lines != NULL)
            {
               if ( temp[0] >= '0' && temp[0] <= '5' )      { daily_tdah++; daily_total++; }
               else if ( temp[0] >= 'A' && temp[0] <= 'F' ) { daily_tofh++; daily_total++; }
               //else                                         { daily_total++; }

               lines = fgets(temp, 64, fp);  // YYMMDDhhmm
               if (lines != NULL)
               {
                  ch = FirstCH[idx];
                  while (!feof(fp))
                  {
                     lines = fgets(temp, 64, fp);  // Fcode, Pcode, Mvalue, Icode, Dstate, Rstate, Pstate
                     if (lines != NULL)
                     {
                        char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                        char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                        // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                        sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                        strncpy(daily5min[ch].Fcode, temp1, 5);   // 시설코드
                        daily5min[ch].Icode = temp4[0];           // 측정항목

                        if ( temp5[0] == '0' )        count[ch][0] += 1;   // 정상
                        else if ( temp5[0] == '1' )   count[ch][1] += 1;   // 비정상범위
                        else if ( temp5[0] == '2' )   count[ch][2] += 1;   // 통신불량
                        else if ( temp5[0] == '4' )   count[ch][3] += 1;   // 전원단절
                        else if ( temp5[0] == '8' )   count[ch][4] += 1;   // 점검중
                        ch++;
                     }
         			}
         		}
         	}
            fclose(fp);
         }
      }

      //for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      //{
      //   printf("SERVER:daily5min[%d].Fcode = %c%c%c%c%c, .Icode = %c\n", ch, daily5min[ch].Fcode[0], daily5min[ch].Fcode[1], 
      //          daily5min[ch].Fcode[2], daily5min[ch].Fcode[3], daily5min[ch].Fcode[4], daily5min[ch].Icode);
      //}
      //printf("SERVER:daily_total = %d, daily_tdah = %d, daily_tofh = %d\n", daily_total, daily_tdah, daily_tofh);

      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         total[ch] = 0;
         for ( i = 0; i < 5; i++ )
         {
            total[ch] += count[ch][i];
         }
      }

      //for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      //{
      //   printf("SERVER:count[%d][0] = %d, count[%d][1] = %d, count[%d][2] = %d, count[%d][3] = %d, count[%d][4] = %d, total[%d] = %d\n",
      //   ch, count[ch][0], ch, count[ch][1], ch, count[ch][2], ch, count[ch][3], ch, count[ch][4], ch, total[ch]);
      //}

      daily_count = 0;
      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         if ( daily5min[ch].Fcode[0] == 'E' || daily5min[ch].Fcode[0] == 'F' || daily5min[ch].Fcode[0] == 'P' )
         {
            daily_count++;
         }
      }
      printf("SERVER:daily_count = %d\n", daily_count);
						
      sprintf(filename, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday);
      fp = fopen(filename, "w");
      if ( fp != NULL )
      {
         fputs("0\n", fp);    // 생성코드
         sprintf(temp, "%04d%02d%02d\n", cur_time.tm_year + 1900, cur_time.tm_mon + 1, cur_time.tm_mday);
         fputs(temp, fp);     // YYYYMMDD(마감기준일)
         sprintf(temp, "%3d\n", daily_total);
         fputs(temp, fp);     // 일자료건수
         sprintf(temp, "%3d\n", daily_tdah);
         fputs(temp, fp);     // TDAH건수
         sprintf(temp, "%3d\n", daily_tofh);
         fputs(temp, fp);     // TOFH건수
         sprintf(temp, "%2d\n", daily_count);
         fputs(temp, fp);     // 항목수

         for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
         {
            if ( daily5min[ch].Fcode[0] == 'E' || daily5min[ch].Fcode[0] == 'F' || daily5min[ch].Fcode[0] == 'P' )
            {
               memset(temp, 0, sizeof(temp));
               strncpy(&temp[ 0], daily5min[ch].Fcode, 5);
               temp[ 5] = ',';
               temp[ 6] = daily5min[ch].Icode;
               temp[ 7] = ',';
               sprintf(buff, "%3d,", count[ch][0]);
               strncpy(&temp[ 8], buff, 4);

               sprintf(buff, "%3d,", count[ch][1]);
               strncpy(&temp[ 12], buff, 4);

               sprintf(buff, "%3d,", count[ch][2]);
               strncpy(&temp[ 16], buff, 4);

               sprintf(buff, "%3d,", count[ch][3]);
               strncpy(&temp[ 20], buff, 4);

               sprintf(buff, "%3d\n", count[ch][4]);
               strncpy(&temp[ 24], buff, 4);
               printf("DAILY:ch = %d, temp = %s", ch, temp);
               fputs(temp, fp); // 시설코드, 측정항목, 정상건수, 비정상범위건수, 통신불량건수, 전원단절건수, 점검중건수
            }
         }
         fclose(fp);
      }

      daily_total = 0;
      daily_tdah = 0;
      daily_tofh = 0;
      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         //memset(&daily30min[ch], 0, sizeof(daily30min[ch]));
         for ( i = 0; i < 5; i++ )
         {
            count[ch][i] = 0;
         }
      }

      for(daily30ptr = 0;  daily30ptr < 48;  daily30ptr++)
      {
         sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday, daily30ptr);
         //printf("HAF File=%s\n", filename);
         fp = fopen(filename, "r");
         if ( fp != NULL )
         {
            lines = fgets(temp, 64, fp);	// 생성코드
            if (lines != NULL)
            {
               if ( temp[0] >= '0' && temp[0] <= '5' )      { daily_tdah++; daily_total++; }
               else if ( temp[0] >= 'A' && temp[0] <= 'F' ) { daily_tofh++; daily_total++; }
               //else                                         { daily_total++; }

               lines = fgets(temp, 64, fp);	// YYMMDDhhmm
               if (lines != NULL)
               {
                  ch = FirstCH[idx];
                  while (!feof(fp))
                  {
                     lines = fgets(temp, 64, fp);  // Fcode, Pcode, Mvalue, Icode, Dstate, Rstate, Pstate
                     if (lines != NULL)
                     {
                        char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                        char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                        // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                        sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                        strncpy(daily30min[ch].Fcode, temp1, 5);           // 시설코드
                        daily30min[ch].Icode = temp4[0];                   // 측정항목
                        //printf("DATA:%s\n", temp);

                        if ( temp5[0] == '0' )        count[ch][0] += 1;   // 정상
                        else if ( temp5[0] == '1' )   count[ch][1] += 1;   // 비정상범위
                        else if ( temp5[0] == '2' )   count[ch][2] += 1;   // 통신불량
                        else if ( temp5[0] == '4' )   count[ch][3] += 1;   // 전원단절
                        else if ( temp5[0] == '8' )   count[ch][4] += 1;   // 점검중
                        ch++;
                     }
      				}
      			}
            }
            fclose(fp);
         }
      }

      //for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      //{
      //   printf("SERVER:daily30min[%d].Fcode = %c%c%c%c%c, .Icode = %c\n", ch, daily30min[ch].Fcode[0], daily30min[ch].Fcode[1], daily30min[ch].Fcode[2],
      //          daily30min[ch].Fcode[3], daily30min[ch].Fcode[4], daily30min[ch].Icode);
      //}
      //printf("SERVER:daily_total = %d, daily_tdah = %d, daily_tofh = %d\n", daily_total, daily_tdah, daily_tofh);

      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         total[ch] = 0;
         for ( i = 0; i < 5; i++ )
         {
            total[ch] += count[ch][i];
         }
      }

      //for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      //{
      //   printf("SERVER:count[%d][0] = %d, count[%d][1] = %d, count[%d][2] = %d, count[%d][3] = %d, count[%d][4] = %d, total[%d] = %d\n",
      //           ch, count[ch][0], ch, count[ch][1], ch, count[ch][2], ch, count[ch][3], ch, count[ch][4], ch, total[ch]);
      //}

      daily_count = 0;
      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         if ( daily30min[ch].Fcode[0] == 'E' || daily30min[ch].Fcode[0] == 'F' || daily30min[ch].Fcode[0] == 'P' )
         {
            daily_count++;
         }
      }
      printf("SERVER:daily_count = %d\n", daily_count);
						

      sprintf(filename, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday);
      fp = fopen(filename, "w");
      if ( fp != NULL )
      {
         fputs("0\n", fp);	// 생성코드
         sprintf(temp, "%04d%02d%02d\n", cur_time.tm_year + 1900, cur_time.tm_mon + 1, cur_time.tm_mday);
         fputs(temp, fp);	// YYYYMMDD(마감기준일)
         sprintf(temp, "%3d\n", daily_total);
         fputs(temp, fp);	// 일자료건수
         sprintf(temp, "%3d\n", daily_tdah);
         fputs(temp, fp);	// TDAH건수
         sprintf(temp, "%3d\n", daily_tofh);
         fputs(temp, fp);	// TOFH건수
         sprintf(temp, "%2d\n", daily_count);
         fputs(temp, fp);	// 항목수
         for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
         {
            if ( daily30min[ch].Fcode[0] == 'E' || daily30min[ch].Fcode[0] == 'F' || daily30min[ch].Fcode[0] == 'P' )
            {
               memset(temp, 0, sizeof(temp));
               strncpy(&temp[ 0], daily30min[ch].Fcode, 5);
               temp[ 5] = ',';
               temp[ 6] = daily30min[ch].Icode;
               temp[ 7] = ',';
               sprintf(buff, "%3d,", count[ch][0]);
               strncpy(&temp[ 8], buff, 4);

               sprintf(buff, "%3d,", count[ch][1]);
               strncpy(&temp[ 12], buff, 4);

               sprintf(buff, "%3d,", count[ch][2]);
               strncpy(&temp[ 16], buff, 4);

               sprintf(buff, "%3d,", count[ch][3]);
               strncpy(&temp[ 20], buff, 4);

               sprintf(buff, "%3d\n", count[ch][4]);
               strncpy(&temp[ 24], buff, 4);
               printf("DAILY:ch = %d, temp = %s", ch, temp);
               fputs(temp, fp); // 시설코드, 측정항목, 정상건수, 비정상범위건수, 통신불량건수, 전원단절건수, 점검중건수
            }
         }
         fclose(fp);
      }
   }
}

void *tcp_server_client(void *argument)
{
   struct   sockaddr_in	remote_addr;

   int      server_fd = 0;
   //fd_set   readfds;
   int      i, j, len, count, txlen;
   int      sockfd;
   int      opt = 1;
   int      fota = 0;
   int      retxtime, retxcnt;

   server_cmd_t cmd;

   char  ip[16] = {0};
   char  port[6] = {0};
   char  txbuf[20480] = {0};
   char  rxbuf[20480] = {0};

   FILE *fp = NULL;
   char temp[256];
   char tmp_url[40+1] = {0};
   char tmp_port[5+1] = {0};
   char tmp_path[50+1] = {0};
   char tmp_user[10+1] = {0};
   char tmp_pass[10+1] = {0};
   char tmp_svrip[15+1] = {0};
   char *lines;
   uint8_t msb;
   uint8_t lsb;

   struct MSG_DATA   *MsgData = (struct MSG_DATA *) rxbuf;
   struct MSG_DATA   *TMsgData = (struct MSG_DATA *) txbuf;

   sleep(2);   // wait server FIFO from tcp_Server()   

   /* fifo open */
   if ((server_fd = open(SERVER_FIFO, O_RDONLY)) < 0)
   {
      printf("S_FIFO recive fifo for read open error:%d\n", errno);
      exit(1);
   }

   //FD_ZERO(&readfds);
   //FD_SET(server_fd, &readfds);
   while (1)
   {
      #if 0
      if ((count = select((server_fd + 1), &readfds, NULL, NULL, (struct timeval *)NULL)) < 0)
      {
         fprintf(stderr, "select error when data is received from TCP-Server:%d\n", errno);
         exit(1);
      }

      if (FD_ISSET(server_fd, &readfds))
      {
      #endif
      len = read(server_fd, (char *)&(cmd), sizeof(server_cmd_t));
      if(len > 0)
      {

         fota = 0;
         txlen = 0;
         switch(cmd.event)
         {
            case TCN2_EVENT:
               printf("SERVER-CLIENT:Making TCN2 Message\n");
               memset(txbuf, 0, sizeof(txbuf));
               txlen = makemessage("TCN2", txbuf, cmd.rdata);
               break;

            case SFTP_EVENT:
               // ftp 실행 
               memset(tmp_url, 0 , sizeof(tmp_url));
               memset(tmp_port, 0 , sizeof(tmp_port));
               memset(tmp_path, 0 , sizeof(tmp_path));
               memset(tmp_user, 0 , sizeof(tmp_user));
               memset(tmp_pass, 0 , sizeof(tmp_pass));
               memset(tmp_svrip, 0 , sizeof(tmp_svrip));
               RemoveChar(FtpInfo.Domain, tmp_url, ' ', sizeof(FtpInfo.Domain));
               RemoveChar(FtpInfo.Port, tmp_port, ' ', sizeof(FtpInfo.Port));
               RemoveChar(FtpInfo.Path, tmp_path, ' ', sizeof(FtpInfo.Path));
               RemoveChar(FtpInfo.ID, tmp_user, ' ', sizeof(FtpInfo.ID));
               RemoveChar(FtpInfo.PWD, tmp_pass, ' ', sizeof(FtpInfo.PWD));
               RemoveChar(FtpInfo.SVRIP, tmp_svrip, ' ', sizeof(FtpInfo.SVRIP));

               #if 1
               system("rm /root/ftp_script.txt");
               fp = fopen("/root/ftp_script.txt", "w");
               if ( fp != NULL )
               {
                  char *tmp_path2 = strstr(tmp_path, ".zip"); 

                  fputs("set net:max-retries 1\n", fp);
                  fputs("set net:timeout 20\n", fp);
                  if(tmp_path2 != NULL)
                  {
                     if(tmp_path[0] == '/')
                        sprintf(temp, "open -p %s sftp://%s\nuser %s %s\nget %s -o /gateway%s\nbye\n", tmp_port, tmp_url, tmp_user, tmp_pass, &tmp_path[0], tmp_path2);
                     else
                        sprintf(temp, "open -p %s sftp://%s\nuser %s %s\nget %s -o /gateway%s\nbye\n", tmp_port, tmp_url, tmp_user, tmp_pass, &tmp_path[0], tmp_path2);
                  }
                  else
                  {
                     if(tmp_path[0] == '/')
                        sprintf(temp, "open -p %s sftp://%s\nuser %s %s\nget %s -o /gateway\nbye\n", tmp_port, tmp_url, tmp_user, tmp_pass, &tmp_path[0]);
                     else
                        sprintf(temp, "open -p %s sftp://%s\nuser %s %s\nget %s -o /gateway\nbye\n", tmp_port, tmp_url, tmp_user, tmp_pass, &tmp_path[0]);
                  }
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                  fclose(fp);
               }

               system("/root/gw1_update.sh");
               //sprintf(temp, "sudo lftp -u '%s:%s' sftp://%s -e \"get -c %s;exit\"", tmp_user, tmp_pass, tmp_url, tmp_path);
               //sprintf(temp, "lftpget -u %s -p %s sftp://%s/%s", tmp_user, tmp_pass, tmp_url, tmp_path);
               //printf("SERVER-CLIENT:temp = %s\n", temp);
               system("sudo lftp -f /root/ftp_script.txt");
               system("/root/gw2_update.sh");
               #else
               #if 1
               {
                  char *tmp_path2 = strstr(tmp_path, ".zip"); 

                  system("/root/gw1_update.sh");
                  memset(temp, 0 , sizeof(temp));
                  sprintf(temp, "sudo sshpass -p %s ssh -y -p %s -l %s %s exit", tmp_pass, tmp_port, tmp_user, tmp_url);
                  printf("SERVER-CLIENT:temp = %s\n", temp);
                  system(temp);

                  memset(temp, 0 , sizeof(temp));
                  if(tmp_path2 != NULL)
                     sprintf(temp, "sudo sshpass -p %s scp -P %s %s@%s:%s /gateway%s", tmp_pass, tmp_port, tmp_user, tmp_url, tmp_path, tmp_path2);
                  else
                     sprintf(temp, "sudo sshpass -p %s scp -P %s %s@%s:%s /gateway", tmp_pass, tmp_port, tmp_user, tmp_url, tmp_path, tmp_path2);
                  system(temp);

                  system("/root/gw2_update.sh");
               }
               #else
               sprintf(temp, "/root/gw_update.sh %s %s %s %s %s", tmp_url, tmp_port, tmp_path, tmp_user, tmp_pass);
               printf("SERVER-CLIENT:temp = %s\n", temp);
               system(temp);
               #endif
               #endif

               sleep(3);

               TUPGOKFlag = 0;
               system("cp /hash.txt /root/hash.txt");
               fp = fopen("/root/result.txt", "r");
               if ( fp != NULL )
               {	// 성공 == > PUPG에 명시된 통신서버IP로 TUPG 메시지 전송
                  lines = fgets(temp, 256, fp);
                  if (lines != NULL)
                  {
                     if ( strncmp(temp, "GOOD", 4) == 0 )
                     {
                        fclose(fp);
                        fp = fopen("/root/hash.txt", "r");
                        if ( fp != NULL )
                        {
                           lines = fgets(temp, 256, fp);
                           if (lines != NULL)
                           {
                              fclose(fp);
                              printf("hash = %s\n", temp);
                              for ( i = 0; i < 32; i++ )
                              {
                                 msb = AsctoMsb(temp[(i * 2) + 0]);
                                 lsb = AsctoLsb(temp[(i * 2) + 1]);
                                 HashCode[i] = (msb | lsb);
                              }
                              printf("HashCode : ");
                              for ( i = 0; i < 32; i++ )
                              {
                                 printf("0x%02x,", HashCode[i]);
                              }
                              printf("\n");
							 						
                              system("rm /root/ota.txt");
                              if((GW_Type & 0x7F) == 0x02)        system("grep -a \"OTA1539T\" /gateway > /root/ota.txt");
                              else if((GW_Type & 0x7F) == 0x01)   system("grep -a \"OTA1539D\" /gateway > /root/ota.txt");
                              else                                system("grep -a \"OTA1539S\" /gateway > /root/ota.txt");
                              fp = fopen("/root/ota.txt", "r");
                              memset(temp, 0 , sizeof(temp));

                              if ( fp != NULL )
                              {
                                 while(1)
                                 {
                                    memset(temp, 0 , sizeof(temp));
                                    lines = fgets(temp, 256, fp);
                                    if(lines == NULL)
                                    {
                                       break;
                                    }
                                    else if(strncmp(temp, "OTA1539", 7) == 0 && temp[8] == ':')
                                    {
                                       break;
                                    }
                                 }
                                 fclose(fp);
                              }

                              if ( temp != NULL )
                              {
                                 // 서버ip를 변경함
                                 sprintf(ServerIP, "\"%s\"", tmp_svrip);
                                 printf("New Server IP=%s\n", tmp_svrip);
                                 fp = fopen("/setup/serverip.txt", "w");
                                 if ( fp != NULL )
                                 {
                                    //sprintf(ServerIP, "\"%s\"", tmp_svrip);
                                    fprintf(fp, "%s\n", ServerIP);
                                    fclose(fp);
                                 }

                                 if((GW_Type & 0x7F) == 0x02)        strncpy(&FWVersionT[strlen(FWVersionT)-2], &temp[strlen(temp)-3], 2);
                                 else if((GW_Type & 0x7F) == 0x01)   strncpy(&FWVersionM[strlen(FWVersionM)-2], &temp[strlen(temp)-3], 2);
                                 else                                strncpy(&FWVersion [strlen(FWVersion) -2], &temp[strlen(temp)-3], 2);

                                 printf("GWVer = %s, %s, %s\n", FWVersion, FWVersionM, FWVersionT);
                                 fp = fopen("/setup/gwver.txt", "w");
                                 if ( fp != NULL )
                                 {
                                    if((GW_Type & 0x7F) == 0x02)        fprintf(fp, "%s\n", FWVersionT);
                                    else if((GW_Type & 0x7F) == 0x01)   fprintf(fp, "%s\n", FWVersionM);
                                    else                                fprintf(fp, "%s\n", FWVersion);

                                    fclose(fp);
                                 }

                                 printf("SERVER-CLIENT:Making TUPG Message\n");
                                 memset(txbuf, 0, sizeof(txbuf));
                                 TUPGOKFlag = 1;
                                 txlen = makemessage2("TUPG");
                                 fota = 1;
                                 continue;
                              }
                              else
                              {	// 실패 ==> 기존 통신서버IP로 TUPG 메시지 전송
                                 printf("SERVER-CLIENT:Making TUPG Message\n");
                                 memset(txbuf, 0, sizeof(txbuf));
                                 TUPGOKFlag = 0;
                                 txlen = makemessage("TUPG", txbuf, cmd.rdata);
                                 fota = 0;
                              }
                           }
                           else
                           {	// 실패 ==> 기존 통신서버IP로 TUPG 메시지 전송
                              fclose(fp);
                              printf("SERVER-CLIENT:Making TUPG Message\n");
                              memset(txbuf, 0, sizeof(txbuf));
                              TUPGOKFlag = 0;
                              txlen = makemessage("TUPG", txbuf, cmd.rdata);
                              fota = 0;
                           }
                        }
                        else
                        {	// 실패 ==> 기존 통신서버IP로 TUPG 메시지 전송
                           printf("SERVER-CLIENT:Making TUPG Message\n");
                           memset(txbuf, 0, sizeof(txbuf));
                           TUPGOKFlag = 0;
                           txlen = makemessage("TUPG", txbuf, cmd.rdata);
                           fota = 0;
                        }
                     }
                     else//if ( strncmp(temp, "FAIL", 4) == 0 )
                     {	// 실패 ==> 기존 통신서버IP로 TUPG 메시지 전송
                        fclose(fp);
                        printf("SERVER-CLIENT:Making TUPG Message\n");
                        memset(txbuf, 0, sizeof(txbuf));
                        TUPGOKFlag = 0;
                        txlen = makemessage("TUPG", txbuf, cmd.rdata);
                        fota = 0;
                     }
                  }
                  else
                  {	// 실패 ==> 기존 통신서버IP로 TUPG 메시지 전송
                     fclose(fp);
                     printf("SERVER-CLIENT:Making TUPG Message\n");
                     memset(txbuf, 0, sizeof(txbuf));
                     TUPGOKFlag = 0;
                     txlen = makemessage("TUPG", txbuf, cmd.rdata);
                     fota = 0;
                  }
               }
               else
               {	// 실패 ==> 기존 통신서버IP로 TUPG 메시지 전송
                  printf("SERVER-CLIENT:Making TUPG Message\n");
                  memset(txbuf, 0, sizeof(txbuf));
                  TUPGOKFlag = 0;
                  txlen = makemessage("TUPG", txbuf, cmd.rdata);
                  fota = 0;
               }
               break;							 

            /*case TUPG_EVENT:
               printf("SERVER-CLIENT:Making TUPG Message\n");
               memset(txbuf, 0, sizeof(txbuf));
               makemessage("TUPG", txbuf);
               break;*/

            case TFCR_EVENT:
               printf("SERVER-CLIENT:Making TFCR Message\n");
               memset(txbuf, 0, sizeof(txbuf));
               txlen = makemessage("TFCR", txbuf, cmd.rdata);
               break;

            case REBOOT_EVENT:
               printf("SERVER-CLIENT:Reboot now\n");
               system("echo 3 > /root/reboot.txt");
               system("echo 0 > /root/rebootcnt.txt");
               system("reboot");
               break;

            case PDUH_EVENT:
               send_tnoh_tofh_tddh(cmd.rdata);
               continue;

            default:
               continue;
         }

         if(txlen == 0)
            continue;

         RemoveChar(ServerIP, ip, '\"', strlen(ServerIP));
         sprintf(port, "%d", ServerPort);

         retxtime = 0;
         retxcnt = 0;
         while(1)
         {
            printf("SERVER-CLIENT:Try to connect to Server\n");
            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if( sockfd == -1 )
            {
               printf("SERVER-CLIENT:create tcp socket failed, errno = %d\n", errno);
               break;   //from while(1)
            }
            setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
            
            memset(&remote_addr, 0, sizeof(remote_addr));
            remote_addr.sin_family = AF_INET;
            remote_addr.sin_addr.s_addr = inet_addr(ip);
            remote_addr.sin_port = htons(atoi(port));
            
            if(connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) <  0)
            {
               printf("SERVER-CLIENT:connect to server fail\n");
               close(sockfd);
               sleep(10);
               if(++retxtime > 2) break;
               continue;
            }

            printf("SERVER-CLIENT:connected to Server\n");
            cmd.event = 0;
            while(1)
            {
               printf("SERVER-CLIENT:Send Data and Wait ACK\n");
               write(sockfd, txbuf, txlen);

               count = read(sockfd, rxbuf, sizeof(rxbuf));
               if(count <= 0)
               {
                  printf("SERVER-CLIENT:disconnected by client\n");
                  sleep(1);
                  if(++retxtime > 30)  cmd.event = 1; // terminate transmission
                  else                 cmd.event = 0; // continue from socket connection
                  break;
               }
               else if(count == 1)
               {
                  if(rxbuf[0] == 0x06)          // ACK
                  {
                     printf("SERVER-CLIENT:Received ACK\n");
                     sendack(sockfd, 0x04);     // EOT
                     cmd.event = 1;             // terminate transmission
                     break;
                  }
                  else if(rxbuf[0] == 0x15)     // NACK
                  {
                     if(retxcnt == 0)
                     {
                        printf("SERVER-CLIENT:Received NACK, send again\n");
                        retxcnt++;
                        continue;
                     }
                     else
                     {
                        printf("SERVER-CLIENT:Received NACK 2 times, send EOT\n");
                        sendack(sockfd, 0x04);  // EOT
                        cmd.event = 1;          // terminate transmission
                        break;
                     }
                  }
               
                  if(rxbuf[0] == 0x04)          // EOT
                  {
                     printf("SERVER-CLIENT:disconnected by client\n");
                     sleep(1);
                     if(++retxtime > 30)  cmd.event = 1; // terminate transmission
                     else                 cmd.event = 0; // continue from socket connection
                     break;
                  }
               }
            }

            close(sockfd);
            if(cmd.event == 1)
            {
               printf("Event is finished\n");
               if(fota == 1)
               {
                   system("echo 2 > /root/reboot.txt");
                   sprintf(temp, "/root/gw_copy.sh %d", pid);
                   printf("SERVER-CLIENT:temp = %s\n", temp);
                   system(temp);
               }
               break;
            }
         }
         // 이부분쯤에 TUPG Message를 전송후 ACK를 수신하였다면 Hash코드가 맞다고 간주하고 gateway 프로그램을 변경하여야 함
         /*
				 sprintf(temp, "/root/gw_copy.sh %d", pid);
				 printf("SERVER-CLIENT:temp = %s\n", temp);
				 system(temp);
				 */
      }
   }
}

static int server_fifo_wfd = NULL;

void *tcp_server(void *argument)
{
   struct sockaddr_in	tcpsocket_addr;
   struct sockaddr_in	client_addr;

   struct   tm *lt_server;
   time_t   ticks_server;
   
   struct   tm *lt_make;
   struct   tm curtime;
   time_t   ticks_make;
   time_t   ticks_30make, ticks_3make;
   
   struct   tm *lt_rcvd;
   struct   tm time_rcvd;
   time_t   ticks_rcvd;
   
   struct   tm *lt_fr;
   struct   tm *lt_to;

   int      j, k, ch, ssidx, ret;
   char     buff[16];
   char     temp[64];
   
   char     filename[64] = {0};

   int      sockfd, clientfd;
   int      i, num, opt = 1;
   int      rxlength, ackwait, txlen;
   uint16_t crc, rxcrc;
   uint8_t  client_cmd;

   unsigned int   port_no;
   socklen_t      sin_size;

   FILE  *fp = NULL;
   char  ip[16] = {0};
   char  port[6] = {0};
   char  txbuf[20480] = {0};
   char  rxbuf[20480] = {0};

   server_cmd_t      cmd;

   struct MSG_DATA   *MsgData = (struct MSG_DATA *) rxbuf;
   struct MSG_DATA   *TMsgData = (struct MSG_DATA *) txbuf;

   // open write fifo
   if ((server_fifo_wfd = open(SERVER_FIFO, O_WRONLY)) < 0)
   {
	   printf("cmd fifo for writing open error:%d\n", errno);
	   exit(1);
   }

	fp = fopen("/root/reboot.txt", "rw");
	if ( fp != NULL )
	{
		fscanf(fp, "%s", temp);
		fclose(fp);
      printf("Reboot Command=%s\n", temp);
      if(temp[0] == '1')
      {
         fp = fopen("/setup/smokestackr.txt", "r");
         if ( fp != NULL )
         {  // 파일이 있음
            fscanf(fp, "%s", RecvCode);
            fclose(fp);
         }

         sleep(2);
         system("echo 0 > /root/reboot.txt");
         cmd.event = TCN2_EVENT;
         strcpy(cmd.rdata, RecvCode);
         sleep(2);
         if(server_fifo_wfd != -1)
         {
            if (write(server_fifo_wfd, (char *)&cmd, sizeof(server_cmd_t)) < 0) // to wait time event
            {
               printf("Writing data to send_fifo is failed!:%d\n", errno);
            }
         }
      }
	}
   sprintf(ip, "%d.%d.%d.%d", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
   sprintf(port, "%d", LocalPort);
	
   sockfd = socket(AF_INET, SOCK_STREAM, 0);
   if ( sockfd == -1 )
   {
      printf("SERVER:create tcp socket failed, errno = %d\n", errno);
      return;
   }
   setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
	
   memset(&tcpsocket_addr, 0, sizeof(tcpsocket_addr));
   tcpsocket_addr.sin_family = AF_INET;
   tcpsocket_addr.sin_addr.s_addr = htonl(INADDR_ANY);
   port_no	= atoi(port);
   tcpsocket_addr.sin_port = htons(port_no);
   //inet_pton(AF_INET, "127.0.0.1", &tcpsocket_addr.sin_addr.s_addr);
	
   if (bind(sockfd, (struct sockaddr *)&tcpsocket_addr, sizeof(tcpsocket_addr)) == -1 )
   {
      printf("SERVER:Bind failed!\n");
      return;
   }
	
   if (listen(sockfd, 10) == -1)
   {
      printf("SERVER:Listen is failed!\n");
      return;
   }

   while (1)
   {
      printf("\nSERVER:wait new client...\n" );
      sin_size = sizeof(client_addr);
      clientfd = accept(sockfd, (struct sockaddr *)&client_addr, &sin_size);
      if ( clientfd == -1 )
      {
         printf("SERVER:Accept is failed[%s]\n", strerror(errno));
         continue;
      }

      printf("SERVER:connected from client\n");
      while(1)
      {
         memset(rxbuf, 0x00, sizeof(rxbuf));
         num = read(clientfd, rxbuf, sizeof(rxbuf));
         if (num == 0)
         {
            printf("SERVER:disconnected by client\n");
            break;
         }

         if (num == 1)
         {
            if(ackwait > 0)
            {
               if(rxbuf[0] == 0x06)          // ACK
               {
                  printf("SERVER:Received ACK\n");
                  ackwait = 0;
                  sendack(clientfd, 0x04);   // EOT
                  client_cmd = DISCON_EVENT;
                  break;
               }
               else if(rxbuf[0] == 0x15)     // NACK
               {
                  if(ackwait == 1)
                  {
                     printf("SERVER:Received NACK, send again\n");
                     if(write(clientfd, txbuf, txlen) < 0)
                     {
                        printf("SERVER:Data sending error\n");
                        continue;
                     }
                     ackwait++;
                  }
                  else
                  {
                     ackwait = 0;
                     printf("SERVER:Received NACK 2 times, send EOT\n");
                     sendack(clientfd, 0x04);   // EOT
                     client_cmd = DISCON_EVENT;
                     break;
                  }
               }
               break;
            }

            if(rxbuf[0] == 0x04)    // EOT
            {
               printf("SERVER:disconnected by client\n");
            }
            break;
         }

         {
            char temp[5];

            memset(temp, 0x00, sizeof(temp));
            strncpy(temp, MsgData->total_len, 4);
            rxlength = atoi(temp);
         }

         if (num != rxlength || rxlength <= 18)
         {
            printf("SERVER:Wrong data length\n");
            continue;
         }

         crc = crc16(rxbuf, num - 2);
         //if(strncmp(MsgData->command, "PUPG", 4) == 0)
         {
            printf("SERVER:recv(%dbytes) = ", num);
            for ( i = 0; i < 18; i++ )
            {
               printf("%c,", rxbuf[i]);
            }
            printf("\n");

            for ( ; i < (num - 2); i++ )
            {
               printf("%02X,", rxbuf[i]);
            }
            printf("0x%02X,", rxbuf[num - 2]);
            printf("0x%02X",  rxbuf[num - 1]);
            printf("\n");
            printf("SERVER:CRC=%x\n", crc);
         }
         //else
         //{
         //   printf("SERVER:recv(%dbytes):%s crc=%x\n", num, rxbuf, crc);
         //}
         rxcrc = ((uint16_t)rxbuf[num-2] << 8) + rxbuf[num-1];

         if(crc != rxcrc)
         {
            printf("SERVER:Wrong checksum\n");
            sendack(clientfd, 0x15);
            continue;
         }

         ackwait = 0;
         memset(RecvCode, 0, sizeof(RecvCode));
         for(i = 0;  i < MAX_SS;  i++)
         {
            if(strncmp(MsgData->smoke_stack, tempSmoke[i], 3) == 0)
               ackwait = 1;
         }

         if(strncmp(MsgData->com_code, &ComCode[1], 7) != 0 || ackwait == 0)
         {
            printf("SERVER:Wrong Company code or Smokestack\n");
            sendack(clientfd, 0x15);
            continue;
         }
         strncpy(RecvCode, MsgData->smoke_stack, 3);

         ackwait = 0;
         client_cmd = 0;
         if(strncmp(MsgData->command, "PFST", 4) == 0)
         {
            char  tempbuf[16];

            if(rxlength != 24)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }

            ssidx = 0;
            for(i = 0;  i < MAX_SS;  i++)
            {
               if(strcmp(tempSmoke[i], "null") == 0)
                  continue;
            
               if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
               {
                  ssidx = i;
                  break;
               }
            }

            memset(tempbuf, 0, sizeof(tempbuf));
            strncpy(tempbuf, &MsgData->dat[0], 4);
            if(TransTime[ssidx] != 9999 && strncmp(tempbuf, "9999", 4) == 0)
               TransFlag[ssidx] = 1;

            TransTime[ssidx] = atoi(tempbuf);
            if(ssidx == 0)       fp = fopen("/setup/transtime.txt", "w");
            else if(ssidx == 1)  fp = fopen("/setup/transtime1.txt", "w");
            else if(ssidx == 2)  fp = fopen("/setup/transtime2.txt", "w");
            else if(ssidx == 3)  fp = fopen("/setup/transtime3.txt", "w");

            if ( fp != NULL )
            {
               fprintf(fp, "%4d\n", TransTime[ssidx]);
               fclose(fp);
            }
            printf("SERVER:Received PFST packet\nTx Time = %d\n", TransTime[ssidx]);
            client_cmd = TCN2_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PSEP", 4) == 0)
         {
            char  tempbuf[16];

            if(rxlength != 36)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }

            memset(tempbuf, 0, sizeof(tempbuf));
            num = SEED_CBC_Decrypt( kecoUserKey, kecoIV, MsgData->dat, 16, tempbuf );
            memset(PassWD, 0, sizeof(PassWD));
            RemoveChar(tempbuf, PassWD, ' ', strlen(tempbuf));
            //strncpy(PassWD, tempbuf, 10);
            fp = fopen("/setup/password.txt", "w");
            if ( fp != NULL )
            {
               fprintf(fp, "%s\n", PassWD);
               fclose(fp);
            }
            printf("SERVER:Received PSEP packet\nPassword = %s\n", PassWD);

            client_cmd = TCN2_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PUPG", 4) == 0)
         {
            char  tempbuf[160];

            if(rxlength != 164)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }

            memset(tempbuf, 0, sizeof(tempbuf));
            num = SEED_CBC_Decrypt( kecoUserKey, kecoIV, MsgData->dat, 144, tempbuf );
            FtpInfo.Type = tempbuf[0];
            strncpy(FtpInfo.Domain, &tempbuf[  1], 40);
            strncpy(FtpInfo.Port,   &tempbuf[ 41],  5);
            strncpy(FtpInfo.Path,   &tempbuf[ 46], 50);
            strncpy(FtpInfo.ID,     &tempbuf[ 96], 10);
            strncpy(FtpInfo.PWD,    &tempbuf[106], 10);
            strncpy(FtpInfo.SVRIP,  &tempbuf[116], 15);

            printf("SERVER:Received PUPG packet\n");
            printf("FTP Type = %c\n", FtpInfo.Type);
            printf("FTP Domain = ");
            for(i = 0;  i < 40;  i++)  printf("%c", FtpInfo.Domain[i]);
            printf("\n");
            printf("FTP Port = %c%c%c%c%c\n", FtpInfo.Port[0], FtpInfo.Port[1], FtpInfo.Port[2], FtpInfo.Port[3], FtpInfo.Port[4]);
            printf("FTP Path = ");
            for(i = 0;  i < 50;  i++)  printf("%c", FtpInfo.Path[i]);
            printf("\n");
            printf("FTP ID = ");
            for(i = 0;  i < 10;  i++)  printf("%c", FtpInfo.ID[i]);
            printf("\n");
            printf("FTP PWD = ");
            for(i = 0;  i < 10;  i++)  printf("%c", FtpInfo.PWD[i]);
            printf("\n");
            printf("FTP Server IP = ");
            for(i = 0;  i < 15;  i++)  printf("%c", FtpInfo.SVRIP[i]);
            printf("\n");

            client_cmd = SFTP_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PVER", 4) == 0)
         {
            memset(txbuf, 0, sizeof(txbuf));
            printf("SERVER:Received PVER packet\n");

            txlen = makemessage("TVER", txbuf, RecvCode);
            if(write(clientfd, txbuf, txlen) < 0)
            {
               printf("SERVER:Data sending error\n");
               break;
            }

            ackwait = 1;
         }
         else if(strncmp(MsgData->command, "PDUH", 4) == 0)
         {
            if(rxlength != 43)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }
            
            // YYMMDDhhmmss ==> 20YY-MM-DD hh:mm:ss Type으로 temp에 변환
            if(strncmp(MsgData->dat, "ALL", 3) == 0)        PDUType = 0;
            else if(strncmp(MsgData->dat, "FIV", 3) == 0)   PDUType = 1;
            else if(strncmp(MsgData->dat, "HAF", 3) == 0)   PDUType = 2;

            memset(temp, 0, sizeof(temp));
            strncpy(&temp[ 0], "20", 2);							// "20"
            strncpy(&temp[ 2], &MsgData->dat[ 3], 2);	// "20YY"
            temp[ 4] = '-';														// "20YY-"
            strncpy(&temp[ 5], &MsgData->dat[ 5], 2);	// "20YY-MM"
            temp[ 7] = '-';														// "20YY-MM-"
            strncpy(&temp[ 8], &MsgData->dat[ 7], 2);	// "20YY-MM-DD"
            temp[10] = ' ';														// "20YY-MM-DD "
            strncpy(&temp[11], &MsgData->dat[ 9], 2);	// "20YY-MM-DD hh"
            temp[13] = ':';														// "20YY-MM-DD hh:"
            strncpy(&temp[14], &MsgData->dat[11], 2);	// "20YY-MM-DD hh:mm"
            temp[16] = ':';														// "20YY-MM-DD hh:mm:"
            strncpy(&temp[17], "00", 2);							// "20YY-MM-DD hh:mm:00"
            memset(&time_rcvd, 0, sizeof(time_rcvd));
            strptime(temp, "%Y-%m-%d %H:%M:%S", &time_rcvd);
            ticks_fr = mktime(&time_rcvd);	// (KST)
            lt_fr = localtime(&ticks_fr);
            ticks_make = time(NULL) + TIMEGAP;	// (KST)
            if(ticks_make < ticks_fr)
            {
               printf("SERVER:Wrong date\n");
               sendack(clientfd, 0x15);
               continue;
            }

            printf("SERVER:PDUH FR:%04d-%02d-%02d %02d:%02d:%02d\n", lt_fr->tm_year + 1900, lt_fr->tm_mon + 1, lt_fr->tm_mday, lt_fr->tm_hour, lt_fr->tm_min, lt_fr->tm_sec);

						switch ( lt_fr->tm_min )
						{
							case  0:
							case  5:
							case 10:
							case 15:
							case 20:
							case 25:
							case 30:
							case 35:
							case 40:
							case 45:
							case 50:
							case 55:
								break;
							case  1:
							case  6:
							case 11:
							case 16:
							case 21:
							case 26:
							case 31:
							case 36:
							case 41:
							case 46:
							case 51:
							case 56:
								ticks_fr += 240;
								break;
							case  2:
							case  7:
							case 12:
							case 17:
							case 22:
							case 27:
							case 32:
							case 37:
							case 42:
							case 47:
							case 52:
							case 57:
								ticks_fr += 180;
								break;
							case  3:
							case  8:
							case 13:
							case 18:
							case 23:
							case 28:
							case 33:
							case 38:
							case 43:
							case 48:
							case 53:
							case 58:
								ticks_fr += 120;
								break;
							case  4:
							case  9:
							case 14:
							case 19:
							case 24:
							case 29:
							case 34:
							case 39:
							case 44:
							case 49:
							case 54:
							case 59:
								ticks_fr += 60;
								break;
							default:
								break;
						}
						
						lt_fr = localtime(&ticks_fr);
						printf("SERVER:PDUH FR:%04d-%02d-%02d %02d:%02d:%02d\n", lt_fr->tm_year + 1900, lt_fr->tm_mon + 1, lt_fr->tm_mday, lt_fr->tm_hour, lt_fr->tm_min, lt_fr->tm_sec);

						memset(temp, 0, sizeof(temp));
						strncpy(&temp[ 0], "20", 2);							// "20"
						strncpy(&temp[ 2], &MsgData->dat[13], 2);	// "20YY"
						temp[ 4] = '-';														// "20YY-"
						strncpy(&temp[ 5], &MsgData->dat[15], 2);	// "20YY-MM"
						temp[ 7] = '-';														// "20YY-MM-"
						strncpy(&temp[ 8], &MsgData->dat[17], 2);	// "20YY-MM-DD"
						temp[10] = ' ';														// "20YY-MM-DD "
						strncpy(&temp[11], &MsgData->dat[19], 2);	// "20YY-MM-DD hh"
						temp[13] = ':';														// "20YY-MM-DD hh:"
						strncpy(&temp[14], &MsgData->dat[21], 2);	// "20YY-MM-DD hh:mm"
						temp[16] = ':';														// "20YY-MM-DD hh:mm:"
						strncpy(&temp[17], "00", 2);							// "20YY-MM-DD hh:mm:00"
						memset(&time_rcvd, 0, sizeof(time_rcvd));
						strptime(temp, "%Y-%m-%d %H:%M:%S", &time_rcvd);
						ticks_to = mktime(&time_rcvd);	// (KST)
						lt_to = localtime(&ticks_to);
						printf("SERVER:PDUH TO:%04d-%02d-%02d %02d:%02d:%02d\n", lt_to->tm_year + 1900, lt_to->tm_mon + 1, lt_to->tm_mday, lt_to->tm_hour, lt_to->tm_min, lt_to->tm_sec);
						
						switch ( lt_to->tm_min )
						{
							case  0:
							case  5:
							case 10:
							case 15:
							case 20:
							case 25:
							case 30:
							case 35:
							case 40:
							case 45:
							case 50:
							case 55:
								break;
							case  1:
							case  6:
							case 11:
							case 16:
							case 21:
							case 26:
							case 31:
							case 36:
							case 41:
							case 46:
							case 51:
							case 56:
								ticks_to -= 60;
								break;
							case  2:
							case  7:
							case 12:
							case 17:
							case 22:
							case 27:
							case 32:
							case 37:
							case 42:
							case 47:
							case 52:
							case 57:
								ticks_to -= 120;
								break;
							case  3:
							case  8:
							case 13:
							case 18:
							case 23:
							case 28:
							case 33:
							case 38:
							case 43:
							case 48:
							case 53:
							case 58:
								ticks_to -= 180;
								break;
							case  4:
							case  9:
							case 14:
							case 19:
							case 24:
							case 29:
							case 34:
							case 39:
							case 44:
							case 49:
							case 54:
							case 59:
								ticks_to -= 240;
								break;
							default:
								break;
						}

						lt_to = localtime(&ticks_to);
						printf("SERVER:PDUH TO:%04d-%02d-%02d %02d:%02d:%02d\n", lt_to->tm_year + 1900, lt_to->tm_mon + 1, lt_to->tm_mday, lt_to->tm_hour, lt_to->tm_min, lt_to->tm_sec);

						if ( ticks_fr <= ticks_to )
						{
							if ( sendTDUHs(clientfd) >= 0 )
							{	// 전송완료
								printf("SERVER:Complete to TDUH\n");
							}
							client_cmd = PDUH_EVENT;
							break;
						}
						else
						{
							printf("SERVER:Wrong StartEndDateTime\n");
							sendack(clientfd, 0x15);
							continue;
						}
         }
         else if(strncmp(MsgData->command, "PSET", 4) == 0)
         {
            int            idx;
            struct timeval times;

            if(rxlength != 32)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }

            YearDateTime[1] = ((MsgData->dat[ 0] - '0') * 10) + (MsgData->dat[ 1] - '0');
            YearDateTime[2] = ((MsgData->dat[ 2] - '0') * 10) + (MsgData->dat[ 3] - '0');
            YearDateTime[3] = ((MsgData->dat[ 4] - '0') * 10) + (MsgData->dat[ 5] - '0');
            YearDateTime[4] = ((MsgData->dat[ 6] - '0') * 10) + (MsgData->dat[ 7] - '0');
            YearDateTime[5] = ((MsgData->dat[ 8] - '0') * 10) + (MsgData->dat[ 9] - '0');
            YearDateTime[6] = ((MsgData->dat[10] - '0') * 10) + (MsgData->dat[11] - '0');
            //strncpy((char *)&YearDateTime[2], &MsgData->dat[0], 12);
            printf("SERVER:Received PSET packet\n");
            printf("Received Time = 20%02d/%02d/%02d %02d-%02d-%02d\n", YearDateTime[1],  YearDateTime[2],
                   YearDateTime[3], YearDateTime[4],  YearDateTime[5],  YearDateTime[6]);
            sendack(clientfd, 0x06);

            memset(temp, 0, sizeof(temp));
            strncpy(&temp[ 0], "20", 2);			// "20"
            strncpy(&temp[ 2], &rxbuf[18], 2);	// "20YY"
            temp[ 4] = '-';										// "20YY-"
            strncpy(&temp[ 5], &rxbuf[20], 2);	// "20YY-MM"
            temp[ 7] = '-';										// "20YY-MM-"
            strncpy(&temp[ 8], &rxbuf[22], 2);	// "20YY-MM-DD"
            temp[10] = ' ';										// "20YY-MM-DD "
            strncpy(&temp[11], &rxbuf[24], 2);	// "20YY-MM-DD hh"
            temp[13] = ':';										// "20YY-MM-DD hh:"
            strncpy(&temp[14], &rxbuf[26], 2);	// "20YY-MM-DD hh:mm"
            temp[16] = ':';										// "20YY-MM-DD hh:mm:"
            strncpy(&temp[17], &rxbuf[28], 2);	// "20YY-MM-DD hh:mm:ss"

            memset(&time_rcvd, 0, sizeof(time_rcvd));
            strptime(temp, "%Y-%m-%d %H:%M:%S", &time_rcvd);
            ticks_rcvd = mktime(&time_rcvd);	// (KST)
            ticks_make = time(NULL) + TIMEGAP;	// (KST)
            printf("SERVER:tick_rcvd=%ld, ticks_make=%ld\n", ticks_rcvd, ticks_make);

            times.tv_sec = ticks_rcvd - TIMEGAP;
            times.tv_usec = 0;
            settimeofday(&times, NULL);
            system("hwclock -w --utc");

            if ( ticks_rcvd > ticks_make )
            {
               Ticks_New = ticks_rcvd;
               Ticks_Cur = ticks_make;
               TickCFlag = 1;

               if(ticks_rcvd - ticks_make >= 259200)     // 시간차가 72시간 이상?
                  ticks_make = ticks_rcvd - 259200;

               ticks_make -= (ticks_make % 60);	// 00초로
               ticks_30make = ticks_make;
               lt_make = localtime(&ticks_make);
               ticks_server = ticks_make;

               pre_make_data();
               clean_5sec_data();

               STATUSData  *M5Status;
               STATUSData  *M30Status;
               REPORTDATA  *M5Data;
               REPORTDATA  *M30Data;

               while (1)
               {
                  curtime.tm_year = lt_make->tm_year;
                  curtime.tm_mon  = lt_make->tm_mon;
                  curtime.tm_mday = lt_make->tm_mday;
                  curtime.tm_hour = lt_make->tm_hour;
                  curtime.tm_min  = lt_make->tm_min;
                  curtime.tm_sec  = lt_make->tm_sec;

                  if ( curtime.tm_hour == 0 && curtime.tm_min == 0)
                  {  // 일일마감자료 생성 요청
                     daily_process(ticks_make);
                     ticks_3make = ticks_make - 24*3600;
                     lt_server = localtime(&ticks_3make);
                     DayFlag = 1;
                     DayMonth[DayWrite] = lt_server->tm_mon + 1;
                     DayDate[DayWrite]  = lt_server->tm_mday;
                     if(++DayWrite >= 3) DayWrite = 0;
                     DayCount++;
                  }

                  if(GW_Type >= 0x80)
                     Make_PowerCut_DataN(ticks_make, ticks_server, 0);
                  else
                     Make_PowerCut_Data(ticks_make, ticks_server, 0);

                  ticks_make += 60;	// 1분 추가
                  lt_make = localtime(&ticks_make);
                  if ( ticks_make >= ticks_rcvd )
                  {
                     printf("SERVER:END:Creat Data5min/data30min:%04d-%02d-%02d %02d:%02d:%02d\n", lt_make->tm_year + 1900, lt_make->tm_mon + 1, lt_make->tm_mday, lt_make->tm_hour, lt_make->tm_min, lt_make->tm_sec);
                     break;
                  }
               }
            }
            else
            {
               ticks_make -= (ticks_make % 60);	// 00초로
               lt_make = localtime(&ticks_make);
               ticks_server = ticks_make;

               while (1)
               {
                  curtime.tm_year = lt_make->tm_year;
                  curtime.tm_mon  = lt_make->tm_mon;
                  curtime.tm_mday = lt_make->tm_mday;
                  curtime.tm_hour = lt_make->tm_hour;
                  curtime.tm_min  = lt_make->tm_min;
                  curtime.tm_sec  = lt_make->tm_sec;

                  if ( curtime.tm_hour == 0 && curtime.tm_min == 0)
                  {  // 일일마감자료 생성 요청
                     for(idx = 0;  idx < MAX_SS;  idx++)
                     {
                        if(strcmp(tempSmoke[idx], "null") == 0)
                           continue;

                        sprintf(filename, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[idx], curtime.tm_mon + 1, curtime.tm_mday);
                        fp = fopen(filename, "w");
                        if ( fp != NULL )
                        {
                           fclose(fp);
                           printf("SERVER:Delete TDDH(5min) : %s\n", filename);
                           sprintf(temp, "rm %s", filename);
                           system(temp);
                        }

                        sprintf(filename, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[idx], curtime.tm_mon + 1, curtime.tm_mday);
                        fp = fopen(filename, "w");
                        if ( fp != NULL )
                        {
                           fclose(fp);
                           printf("SERVER:Delete TDDH(30min) : %s\n", filename);
                           sprintf(temp, "rm %s", filename);
                           system(temp);
                        }
                     }
                  }

                  if ( (curtime.tm_min % 5) == 4 )	// 4,9,14,19,24,29,34,39,44,49,54,59 분
                  {  // 전원단절구간자료 삭제 (5분자료, 30분자료)
                     i = curtime.tm_mon + 1 - 1;
                     j = curtime.tm_mday - 1;
                     k = Calc_0_287(curtime.tm_hour, curtime.tm_min - 4);
                     for(idx = 0;  idx < MAX_SS;  idx++)
                     {
                        if(strcmp(tempSmoke[idx], "null") == 0)
                           continue;

                        sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], curtime.tm_mon + 1, curtime.tm_mday, k);
                        fp = fopen(filename, "w");
                        if ( fp != NULL )
                        {
                           fclose(fp);
                           printf("SERVER:Delete Data5min : %s\n", filename);
                           sprintf(temp, "rm %s\n", filename);
                           system(temp);
                        }
                        if(strncmp(tofhFIV[idx][i][j].Data[k].Time, "HHMM", 4) != 0)
                        {
                           strcpy(tofhFIV[idx][i][j].Data[k].Time, "HHMM");
                           Check_TofhFIV(i+1, j+1, idx);
                        }
                     }

                     if ( (curtime.tm_min % 30) == 29 )	// 29,59 분
                     {
                        i = curtime.tm_mon + 1 - 1;
                        j = curtime.tm_mday - 1;
                        k = Calc_0_47(curtime.tm_hour, curtime.tm_min - 29);

                        for(idx = 0;  idx < MAX_SS;  idx++)
                        {
                           if(strcmp(tempSmoke[idx], "null") == 0)
                              continue;

                           sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], curtime.tm_mon + 1, curtime.tm_mday, k);
                           fp = fopen(filename, "w");
                           if ( fp != NULL )
                           {
                              fclose(fp);
                              printf("SERVER:Delete Data30min : %s\n", filename);
                              sprintf(temp, "rm %s\n", filename);
                              system(temp);
                           }
                           if(strncmp(tofhHAF[idx][i][j].Data[k].Time, "HHMM", 4) != 0)
                           {
                              strcpy(tofhHAF[idx][i][j].Data[k].Time, "HHMM");
                              Check_TofhHAF(i+1, j+1, idx);
                           }
                        }
                     }

                     fp = fopen("/alive/datetime.txt", "w");
                     if ( fp != NULL )
                     {
                        if ( curtime.tm_min == 59 )  // (cur_time.tm_sec == 56)
                        {
                           ticks_3make = (ticks_make + 4);
                           lt_make = localtime(&ticks_3make);
                           sprintf(temp, "%04d-%02d-%02d %02d:%02d:%02d", lt_make->tm_year + 1900, lt_make->tm_mon + 1, lt_make->tm_mday, lt_make->tm_hour, lt_make->tm_min, lt_make->tm_sec);
                        }
                        else
                        {
                           sprintf(temp, "%04d-%02d-%02d %02d:%02d:00", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min + 1);
                        }
                        fprintf(fp, "%s\n", temp);
                        fclose(fp);
                     }
                  }
							
                  ticks_make -= 60;	// 1분 감소
                  lt_make = localtime(&ticks_make);
                  if ( ticks_make <= ticks_rcvd )
                  {
                     break;
                  }
               }
            }

            for(idx = 0;  idx < MAX_SS;  idx++)
               TransFlag[idx] = 1;

            TimeCFlag = 1;
            usleep(10000);
         }
         else if(strncmp(MsgData->command, "PFCC", 4) == 0)
         {
            int         j, idx;
            char			facility[5];
            char			temp[64];

            if(rxlength != 30)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }

            if(GW_Type >= 0x80)
            {
               ssidx = 0xFF;
               for(i = 0;  i < MAX_SS;  i++)
               {
                  if(strcmp(tempSmoke[i], "null") == 0)
                     continue;
               
                  if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
                  {
                     ssidx = i;
                     break;
                  }
               }

               if(ssidx == 0xFF)
               {
                  printf("SERVER:Wrong Chimney Code\n");
                  sendack(clientfd, 0x15);
                  continue;
               }
               else
               {
                  idx = 0;
                  for(j = 0;  j < MAX_CH;  j++)
                  {
                     if(strncmp(&MsgData->dat[0], &AdcInfoInt[j].Facility[1], 5) == 0)
                     {
                        idx = 1;
                  
                        printf("SERVER:Received PFCC packet\n");
                        printf("Old Sisul Code = %c%c%c%c%c\n", MsgData->dat[0], MsgData->dat[1], MsgData->dat[2], MsgData->dat[3], MsgData->dat[4]);
                        printf("New Sisul Code = %c%c%c%c%c\n", MsgData->dat[5], MsgData->dat[6], MsgData->dat[7], MsgData->dat[8], MsgData->dat[9]);
                  
                        strncpy(&AdcInfo[j].Facility[1], &MsgData->dat[5], 5);
                        strncpy(&AdcInfoInt[j].Facility[1], &MsgData->dat[5], 5);
                        
                        sprintf(filename, "/setup/adc%d.txt", j);
                        fp = fopen(filename, "w");
                        if ( fp != NULL )
                        {
                           fprintf(fp, "%s;%s;%s;%s;%s;%0.1f;%0.1f;%0.1f;%d\n", AdcInfoInt[j].Type, AdcInfoInt[j].Status, AdcInfoInt[j].Facility, AdcInfoInt[j].PFacility[0], 
                                   AdcInfoInt[j].Option, (double)AdcInfoInt[j].Min/10, (double)AdcInfoInt[j].Ref/10, (double)AdcInfoInt[j].Max/10, AdcInfoInt[j].OptValue);
                           fclose(fp);
                        }
                        Clear_TransInfo( );
                     }
                  }

                  if(idx == 0)
                  {
                     printf("SERVER:Wrong Facility Code\n");
                     sendack(clientfd, 0x15);
                     continue;
                  }
               }
            }
            else
            {
               ssidx = 0;
               for(i = 0;  i < MAX_SS;  i++)
               {
                  if(strcmp(tempSmoke[i], "null") == 0)
                     continue;
               
                  if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
                  {
                     ssidx = i;
                     break;
                  }
               }

               idx = 0;
               for(j = FirstCH[ssidx];  j < LastCH[ssidx];  j++)
               {
                  if(strncmp(&MsgData->dat[0], &AdcInfo[j].Facility[1], 5) == 0)
                  {
                     idx = 1;

                     printf("SERVER:Received PFCC packet\n");
                     printf("Old Sisul Code = %c%c%c%c%c\n", MsgData->dat[0], MsgData->dat[1], MsgData->dat[2], MsgData->dat[3], MsgData->dat[4]);
                     printf("New Sisul Code = %c%c%c%c%c\n", MsgData->dat[5], MsgData->dat[6], MsgData->dat[7], MsgData->dat[8], MsgData->dat[9]);

                     strncpy(&AdcInfo[j].Facility[1], &MsgData->dat[5], 5);
                     strncpy(&AdcInfoInt[j].Facility[1], &MsgData->dat[5], 5);

                     sprintf(filename, "/setup/adc%d.txt", j);
                     fp = fopen(filename, "w");
                     if ( fp != NULL )
                     {
                        fprintf(fp, "%s;%s;%s;%s;%s;%0.1f;%0.1f;%0.1f;%d\n", AdcInfo[j].Type, AdcInfo[j].Status, AdcInfo[j].Facility, AdcInfo[j].PFacility, 
                                AdcInfo[j].Option, (double)AdcInfo[j].Min/10, (double)AdcInfo[j].Ref/10, (double)AdcInfo[j].Max/10, AdcInfo[j].OptValue);
                        fclose(fp);
                     }
                     Clear_TransInfo( );
                  }
               }

               if(idx == 0)
               {
                  printf("SERVER:Wrong Facility Code\n");
                  sendack(clientfd, 0x15);
                  continue;
               }
            }

            client_cmd = TCN2_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PAST", 4) == 0)
         {
            int      i, j, idx, item, okflag;
            char     temp[10];

            memset(temp, 0x00, sizeof(temp));
            strncpy(temp, &MsgData->dat[0], 2);
            item = atoi(temp);

            if(GW_Type >= 0x80)
            {
               ssidx = 0xFF;
               for(i = 0;  i < MAX_SS;  i++)
               {
                  if(strcmp(tempSmoke[i], "null") == 0)
                     continue;
               
                  if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
                  {
                     ssidx = i;
                     break;
                  }
               }

               if(ssidx == 0xFF)
               {
                  printf("SERVER:Wrong Chimney Code\n");
                  sendack(clientfd, 0x15);
                  continue;
               }

               okflag = 0;
               printf("SERVER:Received PAST packet\n");
               for(i = 0;  i < item;  i++)
               {
                  idx = 0;
                  for(j = 0;  j < MAX_CH;  j++)
                  {
                     if(strncmp(&MsgData->dat[2 + 24*i], &AdcInfoInt[j].Facility[1], 5) == 0 && AdcInfoInt[j].Type[1] == MsgData->dat[7 + 24*i])
                     {
                        idx = 1;
                        break;
                     }
                  }
                  
                  if(idx == 1)
                  {
                     memset(temp, 0x00, sizeof(temp));
                     strncpy(temp, &MsgData->dat[8 + 24*i], 6);
                     AdcInfo[j].Min = (int)(atof(temp)*10);
                     AdcInfoInt[j].Min = (int)(atof(temp)*10);
                     memset(temp, 0x00, sizeof(temp));
                     strncpy(temp, &MsgData->dat[14 + 24*i], 6);
                     AdcInfo[j].Max = (int)(atof(temp)*10);
                     AdcInfoInt[j].Max = (int)(atof(temp)*10);
                     memset(temp, 0x00, sizeof(temp));
                     strncpy(temp, &MsgData->dat[20 + 24*i], 6);
                     AdcInfo[j].Ref = (int)(atof(temp)*10);
                     AdcInfoInt[j].Ref = (int)(atof(temp)*10);

                     strncpy(&AdcInfo[j].Type[1], &MsgData->dat[7 + 24*i], 1);
                     strncpy(&AdcInfoInt[j].Type[1], &MsgData->dat[7 + 24*i], 1);

                     sprintf(filename, "/setup/adc%d.txt", j);
                     fp = fopen(filename, "w");
                     if ( fp != NULL )
                     {
                        fprintf(fp, "%s;%s;%s;%s;%s;%0.1f;%0.1f;%0.1f;%d\n", AdcInfoInt[j].Type, AdcInfoInt[j].Status, AdcInfoInt[j].Facility, AdcInfoInt[j].PFacility[0], 
                                AdcInfoInt[j].Option, (double)AdcInfoInt[j].Min/10, (double)AdcInfoInt[j].Ref/10, (double)AdcInfoInt[j].Max/10, AdcInfoInt[j].OptValue);
                        fclose(fp);
                     }
                     Clear_TransInfo( );

                     printf("Item %d [%c] : ", i+1, AdcInfoInt[j].Type[1]);
                     printf("Min = %6.2f ", ((double)AdcInfoInt[j].Min/10));
                     printf("Max = %6.2f ", ((double)AdcInfoInt[j].Max/10));
                     printf("Ref = %6.2f\n", ((double)AdcInfoInt[j].Ref/10));
                     okflag = 1;
                  }
               }

               if(okflag == 0)
               {
                  printf("SERVER:Wrong PAST packet\n");
                  sendack(clientfd, 0x15);
                  continue;
               }
            }
            else
            {
               ssidx = 0;
               for(i = 0;  i < MAX_SS;  i++)
               {
                  if(strcmp(tempSmoke[i], "null") == 0)
                     continue;
               
                  if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
                  {
                     ssidx = i;
                     break;
                  }
               }

               okflag = 0;
               printf("SERVER:Received PAST packet\n");
               for(i = 0;  i < item;  i++)
               {
                  idx = 0;
                  for(j = FirstCH[ssidx];  j < LastCH[ssidx];  j++)
                  {
                     if(strncmp(&MsgData->dat[2 + 24*i], &AdcInfo[j].Facility[1], 5) == 0 && AdcInfo[j].Type[1] == MsgData->dat[7 + 24*i])
                     {
                        idx = 1;
                        break;
                     }
                  }
                  
                  if(idx == 1)
                  {
                     memset(temp, 0x00, sizeof(temp));
                     strncpy(temp, &MsgData->dat[8 + 24*i], 6);
                     AdcInfo[j].Min = (int)(atof(temp)*10);
                     AdcInfoInt[j].Min = (int)(atof(temp)*10);
                     memset(temp, 0x00, sizeof(temp));
                     strncpy(temp, &MsgData->dat[14 + 24*i], 6);
                     AdcInfo[j].Max = (int)(atof(temp)*10);
                     AdcInfoInt[j].Max = (int)(atof(temp)*10);
                     memset(temp, 0x00, sizeof(temp));
                     strncpy(temp, &MsgData->dat[20 + 24*i], 6);
                     AdcInfo[j].Ref = (int)(atof(temp)*10);
                     AdcInfoInt[j].Ref = (int)(atof(temp)*10);

                     strncpy(&AdcInfo[j].Type[1], &MsgData->dat[7 + 24*i], 1);
                     strncpy(&AdcInfoInt[j].Type[1], &MsgData->dat[7 + 24*i], 1);

                     sprintf(filename, "/setup/adc%d.txt", j);
                     fp = fopen(filename, "w");
                     if ( fp != NULL )
                     {
                        fprintf(fp, "%s;%s;%s;%s;%s;%0.1f;%0.1f;%0.1f;%d\n", AdcInfo[j].Type, AdcInfo[j].Status, AdcInfo[j].Facility, AdcInfo[j].PFacility, 
                                AdcInfo[j].Option, (double)AdcInfo[j].Min/10, (double)AdcInfo[j].Ref/10, (double)AdcInfo[j].Max/10, AdcInfo[j].OptValue);
                        fclose(fp);
                     }
                     Clear_TransInfo( );

                     printf("Item %d [%c] : ", i+1, AdcInfo[j].Type[1]);
                     printf("Min = %6.2f ", ((double)AdcInfo[j].Min/10));
                     printf("Max = %6.2f ", ((double)AdcInfo[j].Max/10));
                     printf("Ref = %6.2f\n", ((double)AdcInfo[j].Ref/10));
                     okflag = 1;
                  }
               }

               if(okflag == 0)
               {
                  printf("SERVER:Wrong PAST packet\n");
                  sendack(clientfd, 0x15);
                  continue;
               }
            }

            printf("SERVER:Received PAST packet\n");
            client_cmd = TCN2_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PFCR", 4) == 0)
         {
            memset(txbuf, 0, sizeof(txbuf));
            printf("SERVER:Received PFCR packet\n");

            txlen = makemessage("TFCR", txbuf, RecvCode);
            if(write(clientfd, txbuf, txlen) < 0)
            {
               printf("SERVER:Data sending error\n");
               break;
            }
            
            ackwait = 1;
         }
         else if(strncmp(MsgData->command, "PFRS", 4) == 0)
         {
            int      i, j, idx, item, okflag;
            char     temp[10];

            memset(temp, 0x00, sizeof(temp));
            strncpy(temp, &MsgData->dat[0], 2);
            item = atoi(temp);

            if(GW_Type >= 0x80)
            {
               ssidx = 0xFF;
               for(i = 0;  i < MAX_SS;  i++)
               {
                  if(strcmp(tempSmoke[i], "null") == 0)
                     continue;
               
                  if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
                  {
                     ssidx = i;
                     break;
                  }
               }

               if(ssidx == 0xFF)
               {
                  printf("SERVER:Wrong Chimney Code\n");
                  sendack(clientfd, 0x15);
                  continue;
               }

               okflag = 0;
               printf("SERVER:Received PFRS packet\n");
               for(i = 0;  i < item;  i++)
               {
                  idx = 0;
                  for(j = 0;  j < MAX_CH;  j++)
                  {
                     if(strncmp(&MsgData->dat[2 + 10*i], &AdcInfoInt[j].Facility[1], 5) == 0)
                     {
                        idx = 1;

                        printf("Item %d : ", i+1);
                        printf("Sisul Code = %c%c%c%c%c :",  AdcInfoInt[j].Facility[1], AdcInfoInt[j].Facility[2],
                                     AdcInfoInt[j].Facility[3], AdcInfoInt[j].Facility[4], AdcInfoInt[j].Facility[5]);
                        printf(" %c%c%c%c%c -->", AdcInfoInt[j].PFacility[ssidx][1], AdcInfoInt[j].PFacility[ssidx][2],
                               AdcInfoInt[j].PFacility[ssidx][3], AdcInfoInt[j].PFacility[ssidx][4], AdcInfoInt[j].PFacility[ssidx][5]);
                        strncpy(&AdcInfo[j].PFacility[1], &MsgData->dat[7 + 10*i], 5);
                        strncpy(&AdcInfoInt[j].PFacility[ssidx][1], &MsgData->dat[7 + 10*i], 5);
                        printf(" %c%c%c%c%c\n", AdcInfoInt[j].PFacility[ssidx][1], AdcInfoInt[j].PFacility[ssidx][2],
                               AdcInfoInt[j].PFacility[ssidx][3], AdcInfoInt[j].PFacility[ssidx][4], AdcInfoInt[j].PFacility[ssidx][5]);

                        sprintf(filename, "/setup/pcode%d.txt", j);
                        fp = fopen(filename, "w");
                        if ( fp != NULL )
                        {
                           fprintf(fp, "%s;%s;%s;%s\n", AdcInfoInt[j].PFacility[0], AdcInfoInt[j].PFacility[1], AdcInfoInt[j].PFacility[2],
                                   AdcInfoInt[j].PFacility[3]);
                           fclose(fp);
                        }
                        Clear_TransInfo( );
                     }
                  }

      #if 1
                  if(idx == 1)
                     okflag = 1;
      #else
                  if(idx == 1)
                  {
                     printf("Item %d : ", i+1);
                     printf("Sisul Code = %c%c%c%c%c :", AdcInfo[j].Facility[1], AdcInfo[j].Facility[2],
                                  AdcInfo[j].Facility[3], AdcInfo[j].Facility[4], AdcInfo[j].Facility[5]);
                     printf(" %c%c%c%c%c -->", AdcInfo[j].PFacility[1], AdcInfo[j].PFacility[2],
                            AdcInfo[j].PFacility[3], AdcInfo[j].PFacility[4], AdcInfo[j].PFacility[5]);
                     strncpy(&AdcInfo[j].PFacility[1], &MsgData->dat[7 + 10*i], 5);
                     printf(" %c%c%c%c%c\n", AdcInfo[j].PFacility[1], AdcInfo[j].PFacility[2],
                            AdcInfo[j].PFacility[3], AdcInfo[j].PFacility[4], AdcInfo[j].PFacility[5]);
                     okflag = 1;

                     sprintf(filename, "/setup/adc%d.txt", j);
                     fp = fopen(filename, "w");
                     if ( fp != NULL )
                     {
                        fprintf(fp, "%s;%s;%s;%s;%s;%0.1f;%0.1f;%0.1f;%d\n", AdcInfo[j].Type, AdcInfo[j].Status, AdcInfo[j].Facility, AdcInfo[j].PFacility, 
                                AdcInfo[j].Option, (double)AdcInfo[j].Min/10, (double)AdcInfo[j].Ref/10, (double)AdcInfo[j].Max/10, AdcInfo[j].OptValue);
                        fclose(fp);
                     }
                  }
      #endif
               }

               if(okflag == 0)
               {
                  printf("SERVER:Wrong Facility Code\n");
                  sendack(clientfd, 0x15);
                  continue;
               }
            }
            else
            {
               ssidx = 0;
               for(i = 0;  i < MAX_SS;  i++)
               {
                  if(strcmp(tempSmoke[i], "null") == 0)
                     continue;
               
                  if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
                  {
                     ssidx = i;
                     break;
                  }
               }

               okflag = 0;
               printf("SERVER:Received PFRS packet\n");
               for(i = 0;  i < item;  i++)
               {
                  idx = 0;
                  for(j = FirstCH[ssidx];  j < LastCH[ssidx];  j++)
                  {
                     if(strncmp(&MsgData->dat[2 + 10*i], &AdcInfo[j].Facility[1], 5) == 0)
                     {
                        idx = 1;

                        printf("Item %d : ", i+1);
                        printf("Sisul Code = %c%c%c%c%c :",  AdcInfo[j].Facility[1], AdcInfo[j].Facility[2],
                                     AdcInfo[j].Facility[3], AdcInfo[j].Facility[4], AdcInfo[j].Facility[5]);
                        printf(" %c%c%c%c%c -->", AdcInfo[j].PFacility[1], AdcInfo[j].PFacility[2],
                               AdcInfo[j].PFacility[3], AdcInfo[j].PFacility[4], AdcInfo[j].PFacility[5]);
                        strncpy(&AdcInfo[j].PFacility[1], &MsgData->dat[7 + 10*i], 5);
                        printf(" %c%c%c%c%c\n", AdcInfo[j].PFacility[1], AdcInfo[j].PFacility[2],
                               AdcInfo[j].PFacility[3], AdcInfo[j].PFacility[4], AdcInfo[j].PFacility[5]);

                        sprintf(filename, "/setup/adc%d.txt", j);
                        fp = fopen(filename, "w");
                        if ( fp != NULL )
                        {
                           fprintf(fp, "%s;%s;%s;%s;%s;%0.1f;%0.1f;%0.1f;%d\n", AdcInfo[j].Type, AdcInfo[j].Status, AdcInfo[j].Facility, AdcInfo[j].PFacility, 
                                   AdcInfo[j].Option, (double)AdcInfo[j].Min/10, (double)AdcInfo[j].Ref/10, (double)AdcInfo[j].Max/10, AdcInfo[j].OptValue);
                           fclose(fp);
                        }
                        Clear_TransInfo( );
                     }
                  }

                  #if 1
                  if(idx == 1)
                     okflag = 1;
                  #else
                  if(idx == 1)
                  {
                     printf("Item %d : ", i+1);
                     printf("Sisul Code = %c%c%c%c%c :", AdcInfo[j].Facility[1], AdcInfo[j].Facility[2],
                                  AdcInfo[j].Facility[3], AdcInfo[j].Facility[4], AdcInfo[j].Facility[5]);
                     printf(" %c%c%c%c%c -->", AdcInfo[j].PFacility[1], AdcInfo[j].PFacility[2],
                            AdcInfo[j].PFacility[3], AdcInfo[j].PFacility[4], AdcInfo[j].PFacility[5]);
                     strncpy(&AdcInfo[j].PFacility[1], &MsgData->dat[7 + 10*i], 5);
                     printf(" %c%c%c%c%c\n", AdcInfo[j].PFacility[1], AdcInfo[j].PFacility[2],
                            AdcInfo[j].PFacility[3], AdcInfo[j].PFacility[4], AdcInfo[j].PFacility[5]);
                     okflag = 1;

                     sprintf(filename, "/setup/adc%d.txt", j);
                     fp = fopen(filename, "w");
                     if ( fp != NULL )
                     {
                        fprintf(fp, "%s;%s;%s;%s;%s;%0.1f;%0.1f;%0.1f;%d\n", AdcInfo[j].Type, AdcInfo[j].Status, AdcInfo[j].Facility, AdcInfo[j].PFacility, 
                                AdcInfo[j].Option, (double)AdcInfo[j].Min/10, (double)AdcInfo[j].Ref/10, (double)AdcInfo[j].Max/10, AdcInfo[j].OptValue);
                        fclose(fp);
                     }
                  }
                  #endif
               }

               if(okflag == 0)
               {
                  printf("SERVER:Wrong Facility Code\n");
                  sendack(clientfd, 0x15);
                  continue;
               }
            }

            client_cmd = TFCR_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PRSI", 4) == 0)
         {
            char  temp1[16], temp2[16];
            int   i, idx;

            if(rxlength != 36)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }

            memset(temp1, 0, sizeof(temp1));
            memset(temp2, 0, sizeof(temp2));
            num = SEED_CBC_Decrypt( kecoUserKey, kecoIV, MsgData->dat, 16, temp1 );
            idx = 0;
            for(i = 0;  i < num;  i++)
            {
               if(temp1[i] != ' ')  temp2[idx++] = temp1[i];
            }

            if(idx == 0)
            {
               printf("SERVER:Wrong Server IP\n");
               sendack(clientfd, 0x15);
               continue;
            }

            memset(ServerIP, 0, sizeof(ServerIP));
            sprintf(ServerIP, "\"%s\"", temp2);
            
            fp = fopen("/setup/serverip.txt", "w");
            if ( fp != NULL )
            {
            	fprintf(fp, "%s\n", ServerIP);
            	fclose(fp);
            }
            
            printf("SERVER:Received PRSI packet\n");
            printf("Server IP = %s\n", ServerIP);
            client_cmd = TCN2_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PDAT", 4) == 0)
         {
            if(rxlength != 21)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }

            if(isdigit(MsgData->dat[0]) == 0)
            {
               printf("SERVER:Wrong Tx Mode\n");
               sendack(clientfd, 0x15);
               continue;
            }

            ssidx = 0;
            for(i = 0;  i < MAX_SS;  i++)
            {
               if(strcmp(tempSmoke[i], "null") == 0)
                  continue;
            
               if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
               {
                  ssidx = i;
                  break;
               }
            }

            printf("SERVER:Received PDAT packet\n");
            printf("TRansmission Mode = %c\n", MsgData->dat[0]);
            transmode[ssidx] = MsgData->dat[0] - '0';
            
            if(ssidx == 0)       fp = fopen("/setup/transmode.txt", "w");
            else if(ssidx == 1)  fp = fopen("/setup/transmode1.txt", "w");
            else if(ssidx == 2)  fp = fopen("/setup/transmode2.txt", "w");
            else if(ssidx == 3)  fp = fopen("/setup/transmode3.txt", "w");

            if ( fp != NULL )
            {
            	fprintf(fp, "%d\n", transmode[ssidx]);
            	fclose(fp);
            }

            client_cmd = TCN2_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PODT", 4) == 0)
         {
            char  temp1[5], temp2[5];
            int   i, idx;

            if(rxlength != 26)
            {
               printf("SERVER:Wrong length\n");
               sendack(clientfd, 0x15);
               continue;
            }

            ssidx = 0;
            for(i = 0;  i < MAX_SS;  i++)
            {
               if(strcmp(tempSmoke[i], "null") == 0)
                  continue;
            
               if(strncmp(RecvCode, tempSmoke[i], 3) == 0)
               {
                  ssidx = i;
                  break;
               }
            }

            memset(temp1, 0, sizeof(temp1));
            strncpy(temp1, &MsgData->dat[0], 3);
            idx = 0;
            for(i = 0;  i < 3;  i++)
            {
               if(temp1[i] != ' ')  temp2[idx++] = temp1[i];
            }

            if(idx == 0)
            {
               printf("SERVER:Wrong Suspend Time\n");
               sendack(clientfd, 0x15);
               continue;
            }
            StartDely[ssidx] = atoi(temp2);
            startcnt[ssidx] = StartDely[ssidx] / 5;

            if(ssidx == 0)       fp = fopen("/setup/startdly.txt", "w");
            else if(ssidx == 1)  fp = fopen("/setup/startdly1.txt", "w");
            else if(ssidx == 2)  fp = fopen("/setup/startdly2.txt", "w");
            else if(ssidx == 3)  fp = fopen("/setup/startdly3.txt", "w");

            if ( fp != NULL )
            {
            	fprintf(fp, "%d\n", StartDely[ssidx]);
            	fclose(fp);
            }

            memset(temp1, 0, sizeof(temp1));
            strncpy(temp1, &MsgData->dat[3], 3);
            idx = 0;
            for(i = 0;  i < 3;  i++)
            {
               if(temp1[i] != ' ')  temp2[idx++] = temp1[i];
            }

            if(idx == 0)
            {
               printf("SERVER:Wrong Suspend Time\n");
               sendack(clientfd, 0x15);
               continue;
            }
            StopDely[ssidx] = atoi(temp2);
            stopcnt[ssidx] = StopDely[ssidx] / 5;

            if(ssidx == 0)       fp = fopen("/setup/stopdly.txt", "w");
            else if(ssidx == 1)  fp = fopen("/setup/stopdly1.txt", "w");
            else if(ssidx == 2)  fp = fopen("/setup/stopdly2.txt", "w");
            else if(ssidx == 3)  fp = fopen("/setup/stopdly3.txt", "w");

            if ( fp != NULL )
            {
            	fprintf(fp, "%d\n", StopDely[ssidx]);
            	fclose(fp);
            }

            printf("SERVER:Received PODT packet\n");
            printf("Start Suspend Time = %d\n", StartDely[ssidx]);
            printf("Stop  Suspend Time = %d\n", StopDely[ssidx]);
            client_cmd = TCN2_EVENT;
            sendack(clientfd, 0x06);
         }
         else if(strncmp(MsgData->command, "PCN2", 4) == 0)
         {
            memset(txbuf, 0, sizeof(txbuf));
            printf("SERVER:Received PCN2 packet\n");

            txlen = makemessage("TCN2", txbuf, RecvCode);
            if(write(clientfd, txbuf, txlen) < 0)
            {
               printf("SERVER:Data sending error\n");
               break;
            }
            
            ackwait = 1;
         }
         else if(strncmp(MsgData->command, "PRBT", 4) == 0)
         {
            fp = fopen("/setup/smokestackr.txt", "w");
            if ( fp != NULL )
            {
               fprintf(fp, "%s\n", RecvCode);
               fclose(fp);
            }

            printf("SERVER:Received Reboot packet\n");
            client_cmd = REBOOT_EVENT;
            sendack(clientfd, 0x06);
         }
         else
         {
            printf("SERVER:Not support Command\n");
            sendack(clientfd, 0x15);
         }

         memset(rxbuf, 0, sizeof(rxbuf));
      }//while(1) read

      if(client_cmd > DISCON_EVENT)
      {
         cmd.event = client_cmd;
         strcpy(cmd.rdata, RecvCode);
         client_cmd = 0;
         if(server_fifo_wfd != -1)
         {
            if (write(server_fifo_wfd, (char *)&cmd, sizeof(server_cmd_t)) < 0) // to wait time event
            {
               printf("Writing data to send_fifo is failed!:%d\n", errno);
            }
         }
      }
      else if(client_cmd == DISCON_EVENT)
      {
         usleep(100000);         // time dela between EOT sending and Disconnect
      }
      close(clientfd);
   }

   close(sockfd);
}


