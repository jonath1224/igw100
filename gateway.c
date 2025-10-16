/*
 * Copyright (c) 2014 Nuvoton technology corporation
 * All rights reserved.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 */

/*
 * 평소일반자료생성시	      1'st line : '0' -> '1','2','3','4','5'
 * 전원단절구간 자료생성시  1'st line : 'A' -> 'B','C','D','E','F'
 *
 */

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
#include <linux/fb.h>
#include <sys/mman.h>
#include <linux/serial.h>

#include	"KISA_SEED_CBC.h"
#include	"KISA_SHA256.h"

#define GATEWAY

#include	"jslee.h"
#include	"structs.h"
#include "frameBuffer.h"

#define  HR24  1
#define  _XOPEN_SOURCE

//#define  RS485_2ND
#define  NEW_ADC_SCHEME

#define  INI_485_ID     1
#define  MAX_485_ID     (MAX_SS - 1)

#define  CLIENTB_FIFO   "/tmp/clientb_fifo"
#define  CLIENTA_FIFO   "/tmp/clienta_fifo"
#define  DISPLAY_FIFO   "/tmp/display_fifo"
#define  MAIN_FIFO      "/tmp/main_fifo"
#define  RS485_FIFO     "/tmp/rs485_fifo"
#define  RS485_2_FIFO   "/tmp/rs485_2_fifo"

//#define ChkCType6(x)    (CHInfo[x].CType != 6)

static int  clienta_fifo_wfd = NULL;
static int  clientb_fifo_wfd = NULL;
static int  display_fifo_wfd = NULL;
static int  main_fifo_wfd    = NULL;
static int  rs485_fifo_wfd   = NULL;
static int  rs485_2_fifo_wfd   = NULL;

FILE     *BTNfp = NULL;

pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

static   struct tm   *lt;
static   time_t      ticks;

static struct termios newtios1, oldtios1; /*termianal settings */
static struct termios newtios2, oldtios2; /*termianal settings */
static struct termios newtios4, oldtios4; /*termianal settings */
static struct termios newtios6, oldtios6; /*termianal settings */

static int saved_uartfd1 = -1;            /*serial port fd */
static int saved_uartfd2 = -1;            /*serial port fd */
static int saved_uartfd4 = -1;            /*serial port fd */
static int saved_uartfd6 = -1;            /*serial port fd */
static int data_tm_mon_save = 12;
static int data_tm_day_save = 31;

static	uint8_t	flag_data_to_clientB[MAX_SS];

static uint8_t Timer500ms = 0;
static uint8_t TimeTick = 0;
static uint8_t TimeTickB = 0;
static timer_t basic_timerID;

char	tempCom[10];
char	tempSmoke[MAX_SS][6];

BYTE kecoUserKey[16] = {0xE9,0xF3,0x94,0x37,0x0A,0xD4,0x05,0x89,0x88,0xE3,0x4F,0x8F,0x08,0x17,0x79,0xF1};
BYTE kecoIV[16] = {0x6F,0xBA,0xD9,0xFA,0x36,0x16,0x25,0x01,0x26,0x8D,0x66,0xA7,0x35,0xA8,0x1A,0x81};
BYTE kecoUserKey2[16] = {0xE9,0xF3,0x94,0x37,0x0A,0xD4,0x05,0x89,0x88,0xE3,0x4F,0x8F,0x08,0x17,0x79,0xF1};
BYTE kecoIV2[16] = {0x6F,0xBA,0xD9,0xFA,0x36,0x16,0x25,0x01,0x26,0x8D,0x66,0xA7,0x35,0xA8,0x1A,0x81};
BYTE TestPlainText[16] = {0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
//BYTE TestPlainText[16] = {0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
BYTE SeedCipherText[80] = {0x00};
BYTE SeedPlainText[80] = {0x00};
int i;
int nSeedPlainTextLen;
int nSeedCipherTextLen;

BYTE ShaPlainText[16] = {0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
BYTE ShaCipherText[32] = {0x00};
int nShaPlainTextLen;

extern	int SEED_CBC_Encrypt( IN BYTE *pbszUserKey, IN BYTE *pbszIV, IN BYTE *pbszPlainText, IN int nSeedPlainTextLen, OUT BYTE *pbszCipherText );
extern	int SEED_CBC_Decrypt( IN BYTE *pbszUserKey, IN BYTE *pbszIV, IN BYTE *pbszCipherText, IN int nSeedCipherTextLen, OUT BYTE *result );

extern	void SHA256_Encrpyt( IN const BYTE *pszMessage, IN UINT uPlainTextLen, OUT BYTE *pszDigest );

extern	uint16_t crc16(char* pData, int length);

extern void *tcp_server(void *argument);
extern void *spi_process(void *argument);
extern void *tcp_server_client(void *argument);

void reset_tty_atexit1(void)
{
	if (saved_uartfd1 != -1)
	{
		tcsetattr(saved_uartfd1, TCSANOW, &oldtios1);
	} 
}

void reset_tty_atexit2(void)
{
	if (saved_uartfd2 != -1)
	{
		tcsetattr(saved_uartfd2, TCSANOW, &oldtios2);
	} 
}

void reset_tty_atexit4(void)
{
	if (saved_uartfd4 != -1)
	{
		tcsetattr(saved_uartfd4, TCSANOW, &oldtios4);
	} 
}

void reset_tty_atexit6(void)
{
	if (saved_uartfd6 != -1)
	{
		tcsetattr(saved_uartfd6, TCSANOW, &oldtios6);
	} 
}

/*cheanup signal handler */
void reset_tty_handler1(int signal)
{
	if (saved_uartfd1 != -1)
	{
		tcsetattr(saved_uartfd1, TCSANOW, &oldtios1);
	}
	_exit(EXIT_FAILURE);
}

/*cheanup signal handler */
void reset_tty_handler2(int signal)
{
	if (saved_uartfd2 != -1)
	{
		tcsetattr(saved_uartfd2, TCSANOW, &oldtios2);
	}
	_exit(EXIT_FAILURE);
}

/*cheanup signal handler */
void reset_tty_handler4(int signal)
{
	if (saved_uartfd4 != -1)
	{
		tcsetattr(saved_uartfd4, TCSANOW, &oldtios4);
	}
	_exit(EXIT_FAILURE);
}

/*cheanup signal handler */
void reset_tty_handler6(int signal)
{
	if (saved_uartfd6 != -1)
	{
		tcsetattr(saved_uartfd6, TCSANOW, &oldtios6);
	}
	_exit(EXIT_FAILURE);
}

void  RemoveQutation(char *instr, char *outstr, int len)
{
   int   i, idx;
   char  digit;

   idx = 0;
   for(i = 0;  i < len;  i++)
   {
      digit = instr[i];
      if(digit != '"')  outstr[idx++] = digit;
   }
}

void to_base36(unsigned int num, char *result, int digitnum) {
   const char  *digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
   char        buffer[10]; // 충분한 버퍼 (최대 32비트 숫자도 충분히 표현 가능)
   int         i = 0, j;

   if(digitnum == 4)       num = num - 10000 + 466560;
   else if(digitnum == 2)  num = num - 100 + 360;

   while (num > 0) {
      buffer[i++] = digits[num % 36];
      num /= 36;
   }

   // 뒤집기
   for (j = 0; j < i; j++) {
      result[j] = buffer[i - j - 1];
   }
   result[i] = '\0';
}

void pre_make_dataN(void)
{
  int	         ch, idx, i;
  ChimneyData  *CData;

   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      for(i = 0;  i < MAX_SS;  i++)
      {
         if(strcmp(tempSmoke[i], "null") == 0)
            continue;

         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         CData = &ChimData[i];
         if(strcmp(AdcInfoInt[ch].Facility, "\"null\"") != 0)
         {
            if(AdcInfoInt[ch].Facility[1] == 'P')        CData->CHInfo[ch].CKind = 1;     // 방지시설
            else if(AdcInfoInt[ch].Facility[1] == 'E')   CData->CHInfo[ch].CKind = 0;     // 배출시설
            else if(AdcInfoInt[ch].Facility[1] == 'F')   CData->CHInfo[ch].CKind = 2;     // 송풍시설
         }
         else                                            CData->CHInfo[ch].CKind = 0xFF;  // 비어있음

         // 측정값의 정상/비정상범위 (idx에 저장)
         idx = 1;	// 정상
         if(ValidADC[ch] == 0 || ValidADC[ch] == 0xFF)
         {
            idx = ValidADC[ch];
         }
         else if((AdcInfoInt[ch].Min != 0 || AdcInfoInt[ch].Max != 0) && AdcInfoInt[ch].Min <= AdcInfoInt[ch].Max)
         {
            if((AdcInfoInt[ch].Max) < ADC_Value[ch])  ADC_Value[ch] = AdcInfoInt[ch].Max;

            if((AdcInfoInt[ch].Min) > ADC_Value[ch] || (AdcInfoInt[ch].Max) < ADC_Value[ch]) idx = 0; // 비정상범위
         }

         // ADC채널정보의 설정상태 (8:점검중, 0:정상, 1:비정상범위)
         if(strcmp(AdcInfoInt[ch].Status, "\"chk\"") == 0)  CData->CHInfo[ch].CStatus = 8;
         else if(idx == 1)                                  CData->CHInfo[ch].CStatus = 0;
         else if(idx == 0xFF)                               CData->CHInfo[ch].CStatus = 2;
         else                                               CData->CHInfo[ch].CStatus = 1;

         // ADC채널정보의 측정항목 설정상태 (0:사용안함, 1:온도, 2:차압, 3:pH, 4:전류[대표], 5:기타)
         if(strcmp(AdcInfoInt[ch].Type, "\"T\"") == 0 || strcmp(AdcInfoInt[ch].Type, "\"t\"") == 0)      CData->CHInfo[ch].CType = 1;
         else if(strcmp(AdcInfoInt[ch].Type, "\"D\"") == 0 || strcmp(AdcInfoInt[ch].Type, "\"d\"") == 0) CData->CHInfo[ch].CType = 2;
         else if(strcmp(AdcInfoInt[ch].Type, "\"H\"") == 0 || strcmp(AdcInfoInt[ch].Type, "\"h\"") == 0) CData->CHInfo[ch].CType = 3;
         else if(strcmp(AdcInfoInt[ch].Type, "\"null\"") == 0)                                           CData->CHInfo[ch].CType = 0;
         else if(strcmp(AdcInfoInt[ch].Type, "\"A\"") == 0)                                              CData->CHInfo[ch].CType = 4;
         else if(strcmp(AdcInfoInt[ch].Type, "\"b\"") == 0 || strcmp(AdcInfoInt[ch].Type, "\"c\"") == 0 ||
                 strcmp(AdcInfoInt[ch].Type, "\"e\"") == 0 || strcmp(AdcInfoInt[ch].Type, "\"f\"") == 0) CData->CHInfo[ch].CType = 6;
         else                                                                                            CData->CHInfo[ch].CType = 5;

         // ADC채널설정상태의 측정항목 설정상태에 따른 가동상태 (0:미가동, 1:가동)
         idx = 0;
         if(CData->CHInfo[ch].CType == 4 || CData->CHInfo[ch].CType == 5)
         {
            if(strcmp(AdcInfoInt[ch].Status, "\"use\"") == 0 && ADC_Value[ch] >= (AdcInfoInt[ch].Ref))
               idx = 1;
         }
         if(idx == 1 && ValidADC[ch] == 1)   CData->CHInfo[ch].COperation = 1;
         else                                CData->CHInfo[ch].COperation = 0;
      }
	}
}
void pre_make_data(void)
{
   int   ch, idx;

   if(GW_Type >= 0x80)
   {
      pre_make_dataN();
      return;
   }

	for(ch = 0;  ch < MAX_CH;  ch++)
	{
		// =========================================================================== ADC채널정보의 시설종류 설정상태
		if(strcmp(AdcInfo[ch].Facility, "\"null\"") != 0)
		{
			if(AdcInfo[ch].Facility[1] == 'P')        CHInfo[ch].CKind = 1;			// 방지시설
			else if(AdcInfo[ch].Facility[1] == 'E')   CHInfo[ch].CKind = 0;			// 배출시설
			else if(AdcInfo[ch].Facility[1] == 'F')   CHInfo[ch].CKind = 2;			// 송풍시설
		}
		else                                         CHInfo[ch].CKind = 0xFF;	// 비어있음
		// =========================================================================== 

		// =========================================================================== 측정값의 정상/비정상범위 (idx에 저장)
		idx = 1;	// 정상
     if(ValidADC[ch] == 0 || ValidADC[ch] == 0xFF)
		{
       idx = ValidADC[ch];
		}
		else if((AdcInfo[ch].Min != 0 || AdcInfo[ch].Max != 0) && AdcInfo[ch].Min <= AdcInfo[ch].Max)
		{
         if((AdcInfo[ch].Max) < ADC_Value[ch])  ADC_Value[ch] = AdcInfo[ch].Max;

			if((AdcInfo[ch].Min) > ADC_Value[ch] || (AdcInfo[ch].Max) < ADC_Value[ch])   idx = 0;	// 비정상범위
		}
		// =========================================================================== ADC채널정보의 설정상태 (8:점검중, 0:정상, 1:비정상범위)
		if(strcmp(AdcInfo[ch].Status, "\"chk\"") == 0)  CHInfo[ch].CStatus = 8;
		else if(idx == 1)                               CHInfo[ch].CStatus = 0;
     else if(idx == 0xFF)                            CHInfo[ch].CStatus = 2;
		else                                            CHInfo[ch].CStatus = 1;
		// =========================================================================== 

		// =========================================================================== ADC채널정보의 측정항목 설정상태 (0:사용안함, 1:온도, 2:차압, 3:pH, 4:전류[대표], 5:기타)
		if(strcmp(AdcInfo[ch].Type, "\"T\"") == 0 || strcmp(AdcInfo[ch].Type, "\"t\"") == 0)      CHInfo[ch].CType = 1;
		else if(strcmp(AdcInfo[ch].Type, "\"D\"") == 0 || strcmp(AdcInfo[ch].Type, "\"d\"") == 0) CHInfo[ch].CType = 2;
		else if(strcmp(AdcInfo[ch].Type, "\"H\"") == 0 || strcmp(AdcInfo[ch].Type, "\"h\"") == 0) CHInfo[ch].CType = 3;
		else if(strcmp(AdcInfo[ch].Type, "\"null\"") == 0)                                        CHInfo[ch].CType = 0;
		else if(strcmp(AdcInfo[ch].Type, "\"A\"") == 0)                                           CHInfo[ch].CType = 4;
		else if(strcmp(AdcInfo[ch].Type, "\"b\"") == 0 || strcmp(AdcInfo[ch].Type, "\"c\"") == 0 ||
              strcmp(AdcInfo[ch].Type, "\"e\"") == 0 || strcmp(AdcInfo[ch].Type, "\"f\"") == 0) CHInfo[ch].CType = 6;
		else                                                                                      CHInfo[ch].CType = 5;
		// =========================================================================== ADC채널설정상태의 측정항목 설정상태에 따른 가동상태 (0:미가동, 1:가동)
		idx = 0;
		if(CHInfo[ch].CType == 4 || CHInfo[ch].CType == 5)
		{
			if(strcmp(AdcInfo[ch].Status, "\"use\"") == 0 && ADC_Value[ch] >= (AdcInfo[ch].Ref))
				idx = 1;
		}

		if(idx == 1 && ValidADC[ch] == 1)   CHInfo[ch].COperation = 1;
		else                                CHInfo[ch].COperation = 0;
		// =========================================================================== 
	}
}

//----------------------------------------------------------------------------------------------
// 5초자료 생성
//----------------------------------------------------------------------------------------------
void make_5sec_dataN(int	ptr)
{
   int         ch, i;
   REPORTData  *repdata;
   ChimneyData *CData;

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         CData = &ChimData[i];
         repdata = &CData->Rep5Sec[ptr];
         if(CData->CHInfo[ch].CType == 0)
         { // ADC채널정보의 측정항목 (0:사용안함)
            repdata->Status[ch].State     = 0xFF;
            repdata->Status[ch].Operation = 0xFF;
            repdata->Status[ch].Value     = 0;
         }
         else
         { // ADC채널정보의 측정항목 (1:온도, 2:차압, 3:pH, 4:전류[대표], 5:기타)
            repdata->Status[ch].State     = CData->CHInfo[ch].CStatus;     // ADC채널정보의 상태 (8:점검중, 0:정상, 1:비정상범위, 2:통신불량)
            repdata->Status[ch].Operation = CData->CHInfo[ch].COperation;	// ADC채널설정상태의 가동상태 (0:미가동, 1:가동)
            if(CData->CHInfo[ch].CStatus == 2 || CData->CHInfo[ch].CStatus == 4)
               repdata->Status[ch].Value     = 0;                          // ADC채널 측정값
            else
               repdata->Status[ch].Value     = ADC_Value[ch];              // ADC채널 측정값
         }
      }
   }
}

void make_5sec_data(int	ptr)
{
  int         ch;
  REPORTData  *repdata;

   if(GW_Type >= 0x80)
   {
      make_5sec_dataN( ptr );
      return;
   }

   repdata = &Rep5Sec[ptr];

  for(ch = 0;  ch < MAX_CH;  ch++)
  {
     if(CHInfo[ch].CType == 0)
     { // ADC채널정보의 측정항목 (0:사용안함)
        repdata->Status[ch].State     = 0xFF;
        repdata->Status[ch].Operation = 0xFF;
        repdata->Status[ch].Value     = 0;
     }
     else
     { // ADC채널정보의 측정항목 (1:온도, 2:차압, 3:pH, 4:전류[대표], 5:기타)
        repdata->Status[ch].State     = CHInfo[ch].CStatus;       // ADC채널정보의 상태 (8:점검중, 0:정상, 1:비정상범위, 2:통신불량)
        repdata->Status[ch].Operation = CHInfo[ch].COperation;	   // ADC채널설정상태의 가동상태 (0:미가동, 1:가동)
        if(CHInfo[ch].CStatus == 2 || CHInfo[ch].CStatus == 4)
           repdata->Status[ch].Value     = 0;                     // ADC채널 측정값
        else
           repdata->Status[ch].Value     = ADC_Value[ch];         // ADC채널 측정값
     }
  }
}

void clean_5sec_dataN(void)
{
   int i, j, k;

   for ( i = 0; i < 60; i++ )
   {
      for ( j = 0; j < MAX_CH; j++ )
      {
         for(k = 0;  k < MAX_SS;  k++)
         {
            ChimData[k].Rep5Sec[i].Status[j].State = 4;     // 자료상태 : 전원단절
            ChimData[k].Rep5Sec[i].Status[j].Operation = 0; // 가동상태 : 미가동
            ChimData[k].Rep5Sec[i].Status[j].Value = 0;     // 측정값   : 0
         }
      }
   }
}

void clean_5sec_data(void)
{
   int i, j;

   if(GW_Type >= 0x80)
   {
      clean_5sec_dataN();
      return;
   }

   for ( i = 0; i < 60; i++ )
   {
      for ( j = 0; j < MAX_CH; j++ )
      {
         Rep5Sec[i].Status[j].State = 4;     // 자료상태 : 전원단절
         Rep5Sec[i].Status[j].Operation = 0; // 가동상태 : 미가동
         Rep5Sec[i].Status[j].Value = 0;     // 측정값   : 0
      }
   }
}

void Clear_TransInfoN(void)
{
   int   i, ch, ssidx, abindex;

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      memset(E5Min[i][0].Trans, 0x00, 4);
      memset(F5Min[i][0].Trans, 0x00, 4);
      memset(P5Min[i][0].Trans, 0x00, 4);

      memset(EInfoInt[i].Type, 0x00, 10);
      strcpy(EInfoInt[i].Type, "\"null\"");
      memset(EInfoInt[i].Status, 0x00, 10);
      strcpy(EInfoInt[i].Status, "\"null\"");
      memset(EInfoInt[i].Facility, 0x00, 10);
      strcpy(EInfoInt[i].Facility, "\"null\"");
      memset(&EInfoInt[i].PFacility, 0x00, 40);
      strcpy(EInfoInt[i].PFacility[0], "\"null\"");
      strcpy(EInfoInt[i].PFacility[1], "\"null\"");
      strcpy(EInfoInt[i].PFacility[2], "\"null\"");
      strcpy(EInfoInt[i].PFacility[3], "\"null\"");
      memset(EInfoInt[i].Option, 0x00, 10);
      strcpy(EInfoInt[i].Option, "\"null\"");
      EInfoInt[i].Chimney = 0;
      EInfoInt[i].Min = 0;
      EInfoInt[i].Max = 0;
      EInfoInt[i].Ref = 0;
      EInfoInt[i].OptValue = 0;

      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         if(AdcInfoInt[ch].Type[1] == 'b')      ssidx = 0;
         else if(AdcInfoInt[ch].Type[1] == 'c') ssidx = 1;
         else if(AdcInfoInt[ch].Type[1] == 'e') ssidx = 2;
         else if(AdcInfoInt[ch].Type[1] == 'f') ssidx = 3;
         else                                   continue;

         if(AdcInfoInt[ch].Facility[1] == 'E')        E5Min[i][0].Trans[ssidx] = ch | 0x80;
         else if(AdcInfoInt[ch].Facility[1] == 'F')   F5Min[i][0].Trans[ssidx] = ch | 0x80;
         else if(AdcInfoInt[ch].Facility[1] == 'P')   P5Min[i][0].Trans[ssidx] = ch | 0x80;
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E5Min[i][0].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"\"") != 0 &&
                  strcmp(AdcInfoInt[ssidx & 0x7F].PFacility[i], "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].PFacility[i], "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&EInfoInt[i], &AdcInfoInt[ssidx & 0x7F], sizeof(ADC_InfoN));
                  EInfoInt[i].Type[1] = 'A';
                  //strcpy(EInfoInt[i].PFacility[i], AdcInfoInt[ssidx & 0x7F].PFacility[i]);
               }
               else
                  E5Min[i][0].Trans[ch] = 0x00;
            }
         }
      }

      memset(FInfoInt[i].Type, 0x00, 10);
      strcpy(FInfoInt[i].Type, "\"null\"");
      memset(FInfoInt[i].Status, 0x00, 10);
      strcpy(FInfoInt[i].Status, "\"null\"");
      memset(FInfoInt[i].Facility, 0x00, 10);
      strcpy(FInfoInt[i].Facility, "\"null\"");
      memset(&FInfoInt[i].PFacility, 0x00, 40);
      strcpy(FInfoInt[i].PFacility[0], "\"null\"");
      strcpy(FInfoInt[i].PFacility[1], "\"null\"");
      strcpy(FInfoInt[i].PFacility[2], "\"null\"");
      strcpy(FInfoInt[i].PFacility[3], "\"null\"");
      memset(FInfoInt[i].Option, 0x00, 10);
      strcpy(FInfoInt[i].Option, "\"null\"");
      FInfoInt[i].Min = 0;
      FInfoInt[i].Max = 0;
      FInfoInt[i].Ref = 0;
      FInfoInt[i].OptValue = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F5Min[i][0].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&FInfoInt[i], &AdcInfoInt[ssidx & 0x7F], sizeof(ADC_InfoN));
                  FInfoInt[i].Type[1] = 'A';
                  //strcpy(FInfoInt[i].PFacility[i], AdcInfoInt[ssidx & 0x7F].PFacility[i]);
               }
               else
                  F5Min[i][0].Trans[ch] = 0x00;
            }
          }
      }

      memset(PInfoInt[i].Type, 0x00, 10);
      strcpy(PInfoInt[i].Type, "\"null\"");
      memset(PInfoInt[i].Status, 0x00, 10);
      strcpy(PInfoInt[i].Status, "\"null\"");
      memset(PInfoInt[i].Facility, 0x00, 10);
      strcpy(PInfoInt[i].Facility, "\"null\"");
      memset(&PInfoInt[i].PFacility, 0x00, 40);
      strcpy(PInfoInt[i].PFacility[0], "\"null\"");
      strcpy(PInfoInt[i].PFacility[1], "\"null\"");
      strcpy(PInfoInt[i].PFacility[2], "\"null\"");
      strcpy(PInfoInt[i].PFacility[3], "\"null\"");
      memset(PInfoInt[i].Option, 0x00, 10);
      strcpy(PInfoInt[i].Option, "\"null\"");
      PInfoInt[i].Min = 0;
      PInfoInt[i].Max = 0;
      PInfoInt[i].Ref = 0;
      PInfoInt[i].OptValue = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P5Min[i][0].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&PInfoInt[i], &AdcInfoInt[ssidx & 0x7F], sizeof(ADC_Info));
                  PInfoInt[i].Type[1] = 'A';
                  //strcpy(PInfoInt[i].PFacility[i], AdcInfoInt[ssidx & 0x7F].PFacility[i]);
               }
               else
                  P5Min[i][0].Trans[ch] = 0x00;
            }
         }
      }
   }
}

void Clear_TransInfo(void)
{
   int   i, ch, ssidx, abindex;

   if(GW_Type >= 0x80)
   {
      Clear_TransInfoN();
      return;
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      memset(E5Min[i][0].Trans, 0x00, 4);
      memset(F5Min[i][0].Trans, 0x00, 4);
      memset(P5Min[i][0].Trans, 0x00, 4);

      memset(EInfo[i].Type, 0x00, 10);
      strcpy(EInfo[i].Type, "\"null\"");
      memset(EInfo[i].Status, 0x00, 10);
      strcpy(EInfo[i].Status, "\"null\"");
      memset(EInfo[i].Facility, 0x00, 10);
      strcpy(EInfo[i].Facility, "\"null\"");
      memset(EInfo[i].PFacility, 0x00, 10);
      strcpy(EInfo[i].PFacility, "\"null\"");
      memset(EInfo[i].Option, 0x00, 10);
      strcpy(EInfo[i].Option, "\"null\"");
      EInfo[i].Min = 0;
      EInfo[i].Max = 0;
      EInfo[i].Ref = 0;
      EInfo[i].OptValue = 0;

      for(ch = FirstCH[i];  ch < LastCH[i];  ch++)
      {
         if(AdcInfo[ch].Type[1] == 'b')      ssidx = 0;
         else if(AdcInfo[ch].Type[1] == 'c') ssidx = 1;
         else if(AdcInfo[ch].Type[1] == 'e') ssidx = 2;
         else if(AdcInfo[ch].Type[1] == 'f') ssidx = 3;
         else                                continue;

         if(AdcInfo[ch].Facility[1] == 'E')        E5Min[i][0].Trans[ssidx] = ch | 0x80;
         else if(AdcInfo[ch].Facility[1] == 'F')   F5Min[i][0].Trans[ssidx] = ch | 0x80;
         else if(AdcInfo[ch].Facility[1] == 'P')   P5Min[i][0].Trans[ssidx] = ch | 0x80;
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E5Min[i][0].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0 &&
                  strcmp(AdcInfo[ssidx & 0x7F].PFacility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].PFacility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&EInfo[i], &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  EInfo[i].Type[1] = 'A';
               }
               else
                  E5Min[i][0].Trans[ch] = 0x00;
            }
         }
      }

      memset(FInfo[i].Type, 0x00, 10);
      strcpy(FInfo[i].Type, "\"null\"");
      memset(FInfo[i].Status, 0x00, 10);
      strcpy(FInfo[i].Status, "\"null\"");
      memset(FInfo[i].Facility, 0x00, 10);
      strcpy(FInfo[i].Facility, "\"null\"");
      memset(FInfo[i].PFacility, 0x00, 10);
      strcpy(FInfo[i].PFacility, "\"null\"");
      memset(FInfo[i].Option, 0x00, 10);
      strcpy(FInfo[i].Option, "\"null\"");
      FInfo[i].Min = 0;
      FInfo[i].Max = 0;
      FInfo[i].Ref = 0;
      FInfo[i].OptValue = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F5Min[i][0].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&FInfo[i], &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  FInfo[i].Type[1] = 'A';
               }
               else
                  F5Min[i][0].Trans[ch] = 0x00;
            }
          }
      }

      memset(PInfo[i].Type, 0x00, 10);
      strcpy(PInfo[i].Type, "\"null\"");
      memset(PInfo[i].Status, 0x00, 10);
      strcpy(PInfo[i].Status, "\"null\"");
      memset(PInfo[i].Facility, 0x00, 10);
      strcpy(PInfo[i].Facility, "\"null\"");
      memset(PInfo[i].PFacility, 0x00, 10);
      strcpy(PInfo[i].PFacility, "\"null\"");
      memset(PInfo[i].Option, 0x00, 10);
      strcpy(PInfo[i].Option, "\"null\"");
      PInfo[i].Min = 0;
      PInfo[i].Max = 0;
      PInfo[i].Ref = 0;
      PInfo[i].OptValue = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P5Min[i][0].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&PInfo[i], &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  PInfo[i].Type[1] = 'A';
               }
               else
                  P5Min[i][0].Trans[ch] = 0x00;
            }
         }
      }
   }
}


void Clear_TransDataN(int ptr)
{
   int   i, ch, ssidx, abindex;

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      memset(&E5Min[i][ptr], 0x00, sizeof(TRANSData)); 
      memset(&F5Min[i][ptr], 0x00, sizeof(TRANSData)); 
      memset(&P5Min[i][ptr], 0x00, sizeof(TRANSData)); 
      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         if(AdcInfoInt[ch].Type[1] == 'b')      ssidx = 0;
         else if(AdcInfoInt[ch].Type[1] == 'c') ssidx = 1;
         else if(AdcInfoInt[ch].Type[1] == 'e') ssidx = 2;
         else if(AdcInfoInt[ch].Type[1] == 'f') ssidx = 3;
         else                                continue;

         if(AdcInfoInt[ch].Facility[1] == 'E')        E5Min[i][ptr].Trans[ssidx] = ch | 0x80;
         else if(AdcInfoInt[ch].Facility[1] == 'F')   F5Min[i][ptr].Trans[ssidx] = ch | 0x80;
         else if(AdcInfoInt[ch].Facility[1] == 'P')   P5Min[i][ptr].Trans[ssidx] = ch | 0x80;
      }

      strncpy(E5Min[i][ptr].Status.FacCode,  "     ", 5);
      strncpy(E5Min[i][ptr].Status.PFacCode, "     ", 5);
      E5Min[i][ptr].Status.State     = 0xFF;
      E5Min[i][ptr].Status.Operation = 0xFF;
      E5Min[i][ptr].Status.Value     = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"\"") != 0 &&
                  strcmp(AdcInfoInt[ssidx & 0x7F].PFacility[i], "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].PFacility[i], "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&E5Min[i][ptr].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  E5Min[i][ptr].Info.Type[1] = 'A';
                  strcpy(E5Min[i][ptr].Info.PFacility, AdcInfoInt[ssidx & 0x7F].PFacility[i]);

                  strncpy(E5Min[i][ptr].Status.FacCode, &AdcInfoInt[ssidx & 0x7F].Facility[1], 5);
                  strncpy(E5Min[i][ptr].Status.PFacCode, &AdcInfoInt[ssidx & 0x7F].PFacility[i][1], 5);
               }
               else
                  E5Min[i][ptr].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfoInt[ssidx & 0x7F].Facility[1], E5Min[i][ptr].Status.FacCode, 5) != 0 ||
                  strncmp(&AdcInfoInt[ssidx & 0x7F].PFacility[i][1], E5Min[i][ptr].Status.PFacCode, 5) != 0)
                  E5Min[i][ptr].Trans[ch] = 0x00;
            }
         }
      }

      strncpy(F5Min[i][ptr].Status.FacCode,  "     ", 5);
      strncpy(F5Min[i][ptr].Status.PFacCode, "     ", 5);
      F5Min[i][ptr].Status.State     = 0xFF;
      F5Min[i][ptr].Status.Operation = 0xFF;
      F5Min[i][ptr].Status.Value     = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&F5Min[i][ptr].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  F5Min[i][ptr].Info.Type[1] = 'A';
                  strcpy(F5Min[i][ptr].Info.PFacility, AdcInfoInt[ssidx & 0x7F].PFacility[i]);

                  strncpy(F5Min[i][ptr].Status.FacCode, &AdcInfoInt[ssidx & 0x7F].Facility[1], 5);
               }
               else
                  F5Min[i][ptr].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfoInt[ssidx & 0x7F].Facility[1], F5Min[i][ptr].Status.FacCode, 5) != 0)
                  F5Min[i][ptr].Trans[ch] = 0x00;
            }
         }
      }

      strncpy(P5Min[i][ptr].Status.FacCode,  "     ", 5);
      strncpy(P5Min[i][ptr].Status.PFacCode, "     ", 5);
      P5Min[i][ptr].Status.State     = 0xFF;
      P5Min[i][ptr].Status.Operation = 0xFF;
      P5Min[i][ptr].Status.Value     = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&P5Min[i][ptr].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  P5Min[i][ptr].Info.Type[1] = 'A';
                  strcpy(P5Min[i][ptr].Info.PFacility, AdcInfoInt[ssidx & 0x7F].PFacility[i]);

                  strncpy(P5Min[i][ptr].Status.FacCode, &AdcInfoInt[ssidx & 0x7F].Facility[1], 5);
               }
               else
                  P5Min[i][ptr].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfoInt[ssidx & 0x7F].Facility[1], P5Min[i][ptr].Status.FacCode, 5) != 0)
                  P5Min[i][ptr].Trans[ch] = 0x00;
            }
         }
      }
   }
}

void Clear_TransData(int ptr)
{
   int   i, ch, ssidx, abindex;

   if(GW_Type >= 0x80)
   {
      Clear_TransDataN(ptr);
      return;
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      memset(&E5Min[i][ptr], 0x00, sizeof(TRANSData)); 
      memset(&F5Min[i][ptr], 0x00, sizeof(TRANSData)); 
      memset(&P5Min[i][ptr], 0x00, sizeof(TRANSData)); 
      for(ch = FirstCH[i];  ch < LastCH[i];  ch++)
      {
         if(AdcInfo[ch].Type[1] == 'b')      ssidx = 0;
         else if(AdcInfo[ch].Type[1] == 'c') ssidx = 1;
         else if(AdcInfo[ch].Type[1] == 'e') ssidx = 2;
         else if(AdcInfo[ch].Type[1] == 'f') ssidx = 3;
         else                                continue;

         if(AdcInfo[ch].Facility[1] == 'E')        E5Min[i][ptr].Trans[ssidx] = ch | 0x80;
         else if(AdcInfo[ch].Facility[1] == 'F')   F5Min[i][ptr].Trans[ssidx] = ch | 0x80;
         else if(AdcInfo[ch].Facility[1] == 'P')   P5Min[i][ptr].Trans[ssidx] = ch | 0x80;
      }

      strncpy(E5Min[i][ptr].Status.FacCode,  "     ", 5);
      strncpy(E5Min[i][ptr].Status.PFacCode, "     ", 5);
      E5Min[i][ptr].Status.State     = 0xFF;
      E5Min[i][ptr].Status.Operation = 0xFF;
      E5Min[i][ptr].Status.Value     = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0 &&
                  strcmp(AdcInfo[ssidx & 0x7F].PFacility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].PFacility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&E5Min[i][ptr].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  E5Min[i][ptr].Info.Type[1] = 'A';

                  strncpy(E5Min[i][ptr].Status.FacCode, &AdcInfo[ssidx & 0x7F].Facility[1], 5);
                  strncpy(E5Min[i][ptr].Status.PFacCode, &AdcInfo[ssidx & 0x7F].PFacility[1], 5);
               }
               else
                  E5Min[i][ptr].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfo[ssidx & 0x7F].Facility[1], E5Min[i][ptr].Status.FacCode, 5) != 0 ||
                  strncmp(&AdcInfo[ssidx & 0x7F].PFacility[1], E5Min[i][ptr].Status.PFacCode, 5) != 0)
                  E5Min[i][ptr].Trans[ch] = 0x00;
            }
         }
      }

      strncpy(F5Min[i][ptr].Status.FacCode,  "     ", 5);
      strncpy(F5Min[i][ptr].Status.PFacCode, "     ", 5);
      F5Min[i][ptr].Status.State     = 0xFF;
      F5Min[i][ptr].Status.Operation = 0xFF;
      F5Min[i][ptr].Status.Value     = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&F5Min[i][ptr].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  F5Min[i][ptr].Info.Type[1] = 'A';

                  strncpy(F5Min[i][ptr].Status.FacCode, &AdcInfo[ssidx & 0x7F].Facility[1], 5);
               }
               else
                  F5Min[i][ptr].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfo[ssidx & 0x7F].Facility[1], F5Min[i][ptr].Status.FacCode, 5) != 0)
                  F5Min[i][ptr].Trans[ch] = 0x00;
            }
         }
      }

      strncpy(P5Min[i][ptr].Status.FacCode,  "     ", 5);
      strncpy(P5Min[i][ptr].Status.PFacCode, "     ", 5);
      P5Min[i][ptr].Status.State     = 0xFF;
      P5Min[i][ptr].Status.Operation = 0xFF;
      P5Min[i][ptr].Status.Value     = 0;
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&P5Min[i][ptr].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  P5Min[i][ptr].Info.Type[1] = 'A';

                  strncpy(P5Min[i][ptr].Status.FacCode, &AdcInfo[ssidx & 0x7F].Facility[1], 5);
               }
               else
                  P5Min[i][ptr].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfo[ssidx & 0x7F].Facility[1], P5Min[i][ptr].Status.FacCode, 5) != 0)
                  P5Min[i][ptr].Trans[ch] = 0x00;
            }
         }
      }
   }
}

//----------------------------------------------------------------------------------------------
// 5분자료 생성 (5초자료 60개 생성후)
//----------------------------------------------------------------------------------------------
void make_5min_dataN(int	ptr, int ref5ptr)
{
   int         i, j, ch, ssidx;
   REPORTData  *repdata;
   int         ncntr, abcntr, nsum, tsum, avg, abindex;
   ChimneyData *CData;

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      CData = &ChimData[i];
      repdata = &CData->Rep5Min[ptr];
      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         memset(repdata->Status[ch].FacCode, 0x00, 6);
         if(strcmp(AdcInfoInt[ch].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ch].Facility, "\"\"") != 0)
            strncpy(repdata->Status[ch].FacCode, &AdcInfoInt[ch].Facility[1], 5);
         else
            strncpy(repdata->Status[ch].FacCode, "     ", 5);

         memset(repdata->Status[ch].PFacCode, 0x00, 6);
         if(strcmp(AdcInfoInt[ch].PFacility[i], "\"null\"") != 0 && strcmp(AdcInfoInt[ch].PFacility[i], "\"\"") != 0)
            strncpy(repdata->Status[ch].PFacCode, &AdcInfoInt[ch].PFacility[i][1], 5);
         else
            strncpy(repdata->Status[ch].PFacCode, "     ", 5);
      }
	
      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if(CData->CHInfo[ch].CType == 0 || (AdcInfoInt[ch].Chimney & (1 << i)) == 0)
         { // ADC채널정보의 측정항목 (0:사용안함)
            repdata->Status[ch].State     = 0xFF;
            repdata->Status[ch].Operation = 0xFF;
            repdata->Status[ch].Value     = 0;
            continue;
         }

         ncntr = 0;     // 5초자료가 정상인것의 갯수
         abcntr = 0;    // 5초자료가 비정상 또는 점검중의 갯수
         nsum = 0;      // 정상자료만 합계
         tsum = 0;      // 전체 합계
         abindex = 0;   // 자료상 우선순위

         for(j = 0;  j < 60;  j++)
         {
            tsum += CData->Rep5Sec[j].Status[ch].Value;
            if(CData->Rep5Sec[j].Status[ch].State == 0)  { ncntr++;  nsum += CData->Rep5Sec[j].Status[ch].Value; }      // ADC채널정보의 상태 (0:정상) 이면
            else                                         { abcntr++; abindex |= CData->Rep5Sec[j].Status[ch].State; }   // ADC채널정보의 상태 (8:점검중, 1:비정상범위) 이면
         }

         if(ncntr >= abcntr)
         { // 정상인것의 갯수가 많으면
            avg = nsum / ncntr;
            repdata->Status[ch].State = 0;
   			if(avg >= (AdcInfoInt[ch].Ref))        repdata->Status[ch].Operation = 1;
   			//else if(avg >= (AdcInfoInt[ch].Ref))   repdata->Status[ch].Operation = 1;
            else                                   repdata->Status[ch].Operation = 0;
            repdata->Status[ch].Value = avg;
         }
         else
         {
            //avg = tsum / abcntr;
            avg = tsum / (ncntr + abcntr);
            if(abindex & 0x08)      repdata->Status[ch].State = 8;
            else if(abindex & 0x04) repdata->Status[ch].State = 4;
            else if(abindex & 0x02) repdata->Status[ch].State = 2;
            else                    repdata->Status[ch].State = 1;

            repdata->Status[ch].Operation = 0;
            repdata->Status[ch].Value     = avg;
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            //if(E5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0)
               {
                  abindex = 1;
                  E5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  E5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  E5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
                  printf("DATA:Update Status : %d, %d, %d\n", E5Min[i][ptr].Status.Operation,
                  E5Min[i][ptr].Status.Value, E5Min[i][ptr].Status.State);
               }
               else if(repdata->Status[ssidx & 0x7F].Operation == 1 && E5Min[i][ptr].Status.Operation != 1)
               {
                  abindex = 1;
                  E5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  E5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  E5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
                  printf("DATA:Update Status : %d, %d, %d\n", E5Min[i][ptr].Status.Operation,
                  E5Min[i][ptr].Status.Value, E5Min[i][ptr].Status.State);
               }
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            //if(F5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0)
               {
                  abindex = 1;
                  F5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  F5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  F5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
               else if(repdata->Status[ssidx & 0x7F].Operation == 1 && F5Min[i][ptr].Status.Operation != 1)
               {
                  abindex = 1;
                  F5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  F5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  F5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            //if(P5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0)
               {
                  abindex = 1;
                  P5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  P5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  P5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
               else if(repdata->Status[ssidx & 0x7F].Operation == 1 && P5Min[i][ptr].Status.Operation != 1)
               {
                  abindex = 1;
                  P5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  P5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  P5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
            }
         }
      }

      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         if(CData->CHInfo[ch].CType != 4)                                                                      // 측정항목이 A(대표전류)가 아니면 OR 굴뚝 설정이 안되어 있으면,
         {
            repdata->Status[ch].PStatus = 3;	   // 방지시설정상여부 : 해당없음
            continue;
         }

         if(strcmp(AdcInfoInt[ch].Facility, "\"null\"") == 0 || strcmp(AdcInfoInt[ch].Facility, "\"\"") == 0)  // 배출시설이 없으면
         {
            repdata->Status[ch].PStatus = 3;                                                                   // 방지시설정상여부 : 해당없음(3)
            continue;
         }

         if(strcmp(AdcInfoInt[ch].PFacility[i], "\"null\"") == 0 || strcmp(AdcInfoInt[ch].PFacility[i], "\"\"") == 0)   // 방지/송풍시설이 없으면
         {
            repdata->Status[ch].PStatus = 3;                                                                            // 방지시설정상여부 : 해당없음(3)
            continue;
         }

         if(repdata->Status[ch].Operation == 0)                                                                         // 배출시설이 미가동이면
         {
            repdata->Status[ch].PStatus = 1;                                                                            // 방지시설정상여부 : 정상(1)
            continue;
         }

         // 배출시설이 가동이면
         abindex = 0;
         for(j = 0;  j < MAX_CH;  j++)
         {
            if((AdcInfoInt[j].Chimney & (1 << i)) == 0)
               continue;

            if(strcmp(AdcInfoInt[ch].PFacility[i], AdcInfoInt[j].Facility) == 0)    // 연관되어있는 방지시설이 있는가를 검색
            {
               abindex = 1;
               break;
            }
         }
         if(strcmp(AdcInfoInt[ch].PFacility[i], F5Min[i][ptr].Info.Facility) == 0)
            abindex = 2;

         if(strcmp(AdcInfoInt[ch].PFacility[i], P5Min[i][ptr].Info.Facility) == 0)
            abindex = 3;

         if(abindex == 0)                                                           // 연관되어있는 방지시설이 없으면
         {
            repdata->Status[ch].PStatus = 3;                                        // 방지시설정상여부 : 해당없음(3)
            continue;
         }

		   // 연관되어있는 방지시설이 있으면
         if(abindex == 1)
         {
            if ( repdata->Status[j].State == 0 )
            {  // 연관되어있는 방지시설의 자료상태가 정상(0)
               if ( repdata->Status[j].Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
               }
               else if ( repdata->Status[ch].State != 0 )
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
                  repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
               }
               else 
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  repdata->Status[ch].PStatus = 0; // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
            }
            else
            {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
               if ( repdata->Status[ch].State != 0 )
               {  // 배출시설이 정상 상태가 아닐?
                  repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 :정상(1)
               }
               else if ( repdata->Status[j].Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  repdata->Status[ch].PStatus = 0;	// 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
               else
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 : 정상(1)
               }
            }
         }
         else if(abindex == 2)
         {
            if ( F5Min[i][ptr].Status.State == 0 )
            {  // 연관되어있는 방지시설의 자료상태가 정상(0)
               if ( F5Min[i][ptr].Status.Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
               }
               else if ( repdata->Status[ch].State != 0 )
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
                  repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
               }
               else 
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  repdata->Status[ch].PStatus = 0; // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
            }
            else
            {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
               if ( repdata->Status[ch].State != 0 )
               {  // 배출시설이 정상 상태가 아닐?
                  repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 :정상(1)
               }
               else if ( F5Min[i][ptr].Status.Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  repdata->Status[ch].PStatus = 0;	// 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
               else
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 : 정상(1)
               }
            }
         }
         else if(abindex == 3)
         {
            if ( P5Min[i][ptr].Status.State == 0 )
            {  // 연관되어있는 방지시설의 자료상태가 정상(0)
               if ( P5Min[i][ptr].Status.Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
               }
               else if ( repdata->Status[ch].State != 0 )
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
                  repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
               }
               else 
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  repdata->Status[ch].PStatus = 0; // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
            }
            else
            {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
               if ( repdata->Status[ch].State != 0 )
               {  // 배출시설이 정상 상태가 아닐?
                  repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 :정상(1)
               }
               else if ( P5Min[i][ptr].Status.Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  repdata->Status[ch].PStatus = 0;	// 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
               else
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 : 정상(1)
               }
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }

      if(abindex == 0)     // 교대에 연관된 채널이 없을때
      {
      }
      else if(E5Min[i][ptr].Status.Operation == 0)    // 배출시설이 미가동이면
      {
         E5Min[i][ptr].Status.PStatus = 1;            // 방지시설정상여부 : 정상(1)
      }
      else
      {
         // 배출시설이 가동이면
         abindex = 0;
         for(ch = 0;  ch < MAX_CH;  ch++)
         {
            if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
               continue;

            if(CData->CHInfo[ch].CType != 4)                                        // 측정항목이 A(대표전류)가 아니면, 패스
               continue;

            if(strcmp(E5Min[i][ptr].Info.PFacility, AdcInfoInt[ch].Facility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
            {
               abindex = 1;
               break;
            }
         }

         if(strcmp(E5Min[i][ptr].Info.PFacility, F5Min[i][ptr].Info.Facility) == 0)
            abindex = 2;

         if(strcmp(E5Min[i][ptr].Info.PFacility, P5Min[i][ptr].Info.Facility) == 0)
            abindex = 3;

         if(abindex == 0)                                                           // 연관되어있는 방지시설이 없으면
         {
            E5Min[i][ptr].Status.PStatus = 3;                                       // 방지시설정상여부 : 해당없음(3)
            continue;
         }

   		// 연관되어있는 방지시설이 있으면
         if(abindex == 1)
         {
            if ( repdata->Status[ch].State == 0 )
            {  // 연관되어있는 방지시설의 자료상태가 정상(0)
               if ( repdata->Status[ch].Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
               else if ( E5Min[i][ptr].Status.State != 0 )
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
               else 
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
            }
            else
            {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
               if ( E5Min[i][ptr].Status.State != 0 )
               {  // 배출시설이 정상 상태가 아닐?
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 :정상(1)
               }
               else if ( repdata->Status[ch].Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
               else
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
            }
         }
         else if(abindex == 2)
         {
            if ( F5Min[i][ptr].Status.State == 0 )
            {  // 연관되어있는 방지시설의 자료상태가 정상(0)
               if ( F5Min[i][ptr].Status.Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
               else if ( E5Min[i][ptr].Status.State != 0 )
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
               else 
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
            }
            else
            {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
               if ( E5Min[i][ptr].Status.State != 0 )
               {  // 배출시설이 정상 상태가 아닐?
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 :정상(1)
               }
               else if ( F5Min[i][ptr].Status.Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
               else
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
            }
         }
         else if(abindex == 3)
         {
            if ( P5Min[i][ptr].Status.State == 0 )
            {  // 연관되어있는 방지시설의 자료상태가 정상(0)
               if ( P5Min[i][ptr].Status.Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
               else if ( E5Min[i][ptr].Status.State != 0 )
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
               else 
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
            }
            else
            {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
               if ( E5Min[i][ptr].Status.State != 0 )
               {  // 배출시설이 정상 상태가 아닐?
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 :정상(1)
               }
               else if ( P5Min[i][ptr].Status.Operation == 1 )
               {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
                  E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
               }
               else
               {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
                  E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
               }
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(F5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)                       // 교대에 연관된 채널이 없을때
         F5Min[i][ptr].Status.PStatus = 3;   // 방지시설정상여부 : 해당없음(3)

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(P5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)                       // 교대에 연관된 채널이 없을때
         P5Min[i][ptr].Status.PStatus = 3;   // 방지시설정상여부 : 해당없음(3)

      // ------------------------------------------------------------------------------------------------------------
      // 배출시설가동유예시간 및 방지시설중지유예시간을 세팅
      // ------------------------------------------------------------------------------------------------------------
      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         if(CData->CHInfo[ch].CType != 4)                       // 측정항목이 A(대표전류)가 아니면
            continue;

         CData->ErunCurr[ch] = repdata->Status[ch].Operation;   // 0:미가동, 1:가동
         CData->PrunCurr[ch] = repdata->Status[ch].Operation;   // 0:미가동, 1:가동
         //printf("DATA:[%d] ---> [%d]\n", CData->ErunPrvs[ch], CData->ErunCurr[ch]);

   		if ( CData->ErunCurr[ch] == 1 )
   		{
   			if ( CData->ErunPrvs[ch] == 0 )
   			{	// 가동이 시작되었음
   			   abindex = 0;
               for(j = 0;  j < MAX_CH;  j++)
               {
                  if((AdcInfoInt[j].Chimney & (1 << i)) == 0)
                     continue;

                  if(CData->CHInfo[j].CType != 4)                                      // 측정항목이 A(대표전류)가 아니면
                     continue;

                  if(strcmp(AdcInfoInt[ch].PFacility[i], AdcInfoInt[j].Facility) == 0) // 연관되어있는 방지시설이 있는가를 검색
                  {
                     abindex = 1;
                     break;
                  }
               }
               if(F5Min[i][ptr].Info.Type[1] == 'A')
               {
                  if(strcmp(AdcInfoInt[ch].PFacility[i], F5Min[i][ptr].Info.Facility) == 0)
                     abindex = 1;
               }
               if(P5Min[i][ptr].Info.Type[1] == 'A')
               {
                  if(strcmp(AdcInfoInt[ch].PFacility[i], P5Min[i][ptr].Info.Facility) == 0)
                     abindex = 1;
               }

               if(abindex == 1)
               {
   				   CData->Eoffon[ch] = ref5ptr;
   				   printf("DATA:START[%d]...Off ==> On, ref5ptr = %d\n", ch, ref5ptr);
               }

   			}
   		}
   		CData->ErunPrvs[ch] = CData->ErunCurr[ch];

   		//-----------------------------------------------------------------------------------------------------------
   		if ( CData->PrunCurr[ch] == 0 )
   		{
   			if ( CData->PrunPrvs[ch] == 1 )
   			{	// 가동이 중단되었음
   			   abindex = 0;
               for(j = 0;  j < MAX_CH;  j++)
               {
                  if((AdcInfoInt[j].Chimney & (1 << i)) == 0)
                     continue;

                  if(CData->CHInfo[j].CType != 4)                                          // 측정항목이 A(대표전류)가 아니면
                     continue;

                  if(strcmp(AdcInfoInt[j].PFacility[i], AdcInfo[ch].Facility) == 0)       // 연관되어있는 방지시설이 있는가를 검색
                  {
                     abindex = 1;
                     break;
                  }
               }
               if(abindex == 1)
               {
      				CData->Ponoff[j] = ref5ptr;
      				printf("DATA:STOP[%d]...On ==> Off, ref5ptr = %d\n", j, ref5ptr);
               }

               if(E5Min[i][ptr].Info.Type[1] == 'A')
               {
                  if(strcmp(AdcInfoInt[ch].Facility, E5Min[i][ptr].Info.PFacility) == 0)
                  {
                     TEonoff[i] = ref5ptr;
                     printf("DATA:TR-STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
                  }
               }
   			}
   		}
   		CData->PrunPrvs[ch] = CData->PrunCurr[ch];
         //-------------------------------------------------------------------------------------------------------------
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         TEErunCurr[i] = E5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
         TEPrunCurr[i] = E5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동

         if ( TEErunCurr[ch] == 1 )
         {
            if ( TEErunPrvs[ch] == 0 )
            {  // 가동이 시작되었음
               abindex = 0;
               for(ch = 0;  ch < MAX_CH;  ch++)
               {
                  if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
                     continue;

                  if(CData->CHInfo[ch].CType != 4)                                        // 측정항목이 A(대표전류)가 아니면, 패스
                     continue;
               
                  if(strcmp(E5Min[i][ptr].Info.PFacility, AdcInfoInt[ch].Facility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
                  {
                     abindex = 1;
                     break;
                  }
               }
               if(strcmp(E5Min[i][ptr].Info.PFacility, F5Min[i][ptr].Info.Facility) == 0)
                  abindex = 1;
               
               if(strcmp(E5Min[i][ptr].Info.PFacility, P5Min[i][ptr].Info.Facility) == 0)
                  abindex = 1;

               if(abindex == 1)
               {
   				   TEoffon[i] = ref5ptr;
   				   printf("DATA:TRANS-START[%d]...Off ==> On, ref5ptr = %d\n", i, ref5ptr);
               }
            }
         }
         TEErunPrvs[i] = TEErunCurr[i];
      }
      //-------------------------------------------------------------------------------------------------------------

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(F5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         TFErunCurr[i] = F5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
         TFPrunCurr[i] = F5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동

   		if ( TFPrunCurr[i] == 0 )
   		{
   			if ( TFPrunPrvs[i] == 1 )
   			{	// 가동이 중단되었음
   			   abindex = 0;
               for(ch = 0;  ch < MAX_CH;  ch++)
               {
                  if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
                     continue;

                  if(CData->CHInfo[ch].CType != 4)                                           // 측정항목이 A(대표전류)가 아니면
                     continue;

                  if(strcmp(F5Min[i][ptr].Info.Facility, AdcInfoInt[ch].PFacility[i]) == 0)  // 연관되어있는 방지시설이 있는가를 검색
                  {
                     abindex = 1;
                     break;
                  }
               }
               if(abindex == 1)
               {
      				CData->Ponoff[ch] = ref5ptr;
      				printf("DATA:STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
               }
               if(E5Min[i][ptr].Info.Type[1] == 'A')
               {
                  if(strcmp(E5Min[i][ptr].Info.PFacility, F5Min[i][ptr].Info.Facility) == 0)
                  {
                     TEonoff[i] = ref5ptr;
                     printf("DATA:TR-STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
                  }
               }
   			}
   		}
   		TFPrunPrvs[i] = TFPrunCurr[i];
      }
      //-------------------------------------------------------------------------------------------------------------

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(P5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         TPErunCurr[i] = P5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
         TPPrunCurr[i] = P5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
      
         if ( TPPrunCurr[i] == 0 )
         {
            if ( TPPrunPrvs[i] == 1 )
            {  // 가동이 중단되었음
               abindex = 0;
               for(ch = 0;  ch < MAX_CH;  ch++)
               {
                  if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
                     continue;

                  if(CData->CHInfo[ch].CType != 4)                                           // 측정항목이 A(대표전류)가 아니면
                     continue;
      
                  if(strcmp(AdcInfoInt[ch].PFacility[i], P5Min[i][ptr].Info.Facility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
                  {
                     abindex = 1;
                     break;
                  }
               }
               if(abindex == 1)
               {
                  Ponoff[ch] = ref5ptr;
                  printf("DATA:STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
               }
               if(E5Min[i][ptr].Info.Type[1] == 'A')
               {
                  if(strcmp(E5Min[i][ptr].Info.PFacility, P5Min[i][ptr].Info.Facility) == 0)
                  {
                     TEonoff[i] = ref5ptr;
                     printf("DATA:TR-STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
                  }
               }
            }
         }
         TPPrunPrvs[i] = TPPrunCurr[i];
      }
      //-------------------------------------------------------------------------------------------------------------
   
   	// ------------------------------------------------------------------------------------------------------------
   	// 배출가동유예시간 및 방지중지유예시간을 감안하여 비정상(0) ==> 비정상유예(8,9) 변경
   	// ------------------------------------------------------------------------------------------------------------
      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         if(CData->CHInfo[ch].CType != 4)          // 측정항목이 A(대표전류)가 아니면
         {
            continue;
         }
         if(CData->CHInfo[ch].CKind != 0)          // 배출시설이 아니면
         {
            continue;
         }

         // ----------------------------------------------------------------------------------------------------------
         //if(repdata->Status[ch].PStatus == 0)      // 방지시설정상여부 : 비정상(0)
         //{
            if ( CData->Ponoff[ch] != 288 )
            {	// 방지시설 중지시작위치가 있음
               for ( j = 0; j < stopcnt[i]; j++ )
               {
                  abcntr = (CData->Ponoff[ch] + j);
                  if ( abcntr > 287 ) abcntr -= 287;
                  if ( abcntr == ref5ptr)
                  {
                     repdata->Status[ch].PStatus = 8; // 방지시설정상여부 : 비정상(0) ==> 비정상유예(8) 변환
                  }
               }
            }
         //}
         // ----------------------------------------------------------------------------------------------------------
         //if(repdata->Status[ch].PStatus == 0)         // 방지시설정상여부 : 비정상(0)
         //{
            if ( CData->Eoffon[ch] != 288 )
            {	// 배출시설 가동시작위치가 있음
               for ( j = 0; j < startcnt[i]; j++ )
               {
                  ncntr = (CData->Eoffon[ch] + j);
                  if ( ncntr > 287 ) ncntr -= 287;
                  if ( ncntr == ref5ptr)
                  {
                     repdata->Status[ch].PStatus = 9; // 방지시설정상여부 : 비정상(0) ==> 비정상유예(9) 변환
                  }
               }
            }
         //}
         // ----------------------------------------------------------------------------------------------------------
   	}

      // ----------------------------------------------------------------------------------------------------------
      //if(repdata->Status[ch].PStatus == 0)            // 방지시설정상여부 : 비정상(0)
      //{
         if ( TEonoff[i] != 288 )
         {	// 방지시설 중지시작위치가 있음
            for ( ch = 0;  ch < stopcnt[i];  ch++ )
            {
               abcntr = (TEonoff[i] + ch);
               if ( abcntr > 287 ) abcntr -= 287;
               if ( abcntr == ref5ptr)
               {
                  E5Min[i][ptr].Status.PStatus = 8;   // 방지시설정상여부 : 비정상(0) ==> 비정상유예(8) 변환
               }
            }
         }
      //}
      // ----------------------------------------------------------------------------------------------------------
      //if(repdata->Status[ch].PStatus == 0)            // 방지시설정상여부 : 비정상(0)
      //{
         if ( TEoffon[i] != 288 )
         {	// 배출시설 가동시작위치가 있음
            for (ch = 0;  ch < startcnt[i];  ch++ )
            {
               ncntr = (TEoffon[i] + ch);
               if ( ncntr > 287 ) ncntr -= 287;
               if ( ncntr == ref5ptr)
               {
                  E5Min[i][ptr].Status.PStatus = 9;   // 방지시설정상여부 : 비정상(0) ==> 비정상유예(9) 변환
               }
            }
         }
      //}
      // ----------------------------------------------------------------------------------------------------------
   }
}

void make_5min_data(int	ptr, int ref5ptr)
{
   int         i, ch, ssidx;
   REPORTData  *repdata;
   int         ncntr, abcntr, nsum, tsum, avg, abindex;

   Clear_TransData(ptr);
   Clear_TransInfo( );

   if(GW_Type >= 0x80)
   {
      make_5min_dataN(ptr, ref5ptr);
      return;
   }

   repdata = &Rep5Min[ptr];
   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      memset(repdata->Status[ch].FacCode, 0x00, 6);
      if(strcmp(AdcInfo[ch].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ch].Facility, "\"\"") != 0)
         strncpy(repdata->Status[ch].FacCode, &AdcInfo[ch].Facility[1], 5);
      else
         strncpy(repdata->Status[ch].FacCode, "     ", 5);

      memset(repdata->Status[ch].PFacCode, 0x00, 6);
      if(strcmp(AdcInfo[ch].PFacility, "\"null\"") != 0 && strcmp(AdcInfo[ch].PFacility, "\"\"") != 0)
         strncpy(repdata->Status[ch].PFacCode, &AdcInfo[ch].PFacility[1], 5);
      else
         strncpy(repdata->Status[ch].PFacCode, "     ", 5);
   }
	
   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      if(CHInfo[ch].CType == 0)
      { // ADC채널정보의 측정항목 (0:사용안함)
         repdata->Status[ch].State     = 0xFF;
         repdata->Status[ch].Operation = 0xFF;
         repdata->Status[ch].Value     = 0;
         continue;
      }

      ncntr = 0;	// 5초자료가 정상인것의 갯수
      abcntr = 0;	// 5초자료가 비정상 또는 점검중의 갯수
      nsum = 0;		// 정상자료만 합계
      tsum = 0;		// 전체 합계
      abindex = 0;// 자료상 우선순위

      for(i = 0;  i < 60;  i++)
      {
         tsum += Rep5Sec[i].Status[ch].Value;
         if(Rep5Sec[i].Status[ch].State == 0)   { ncntr++;  nsum += Rep5Sec[i].Status[ch].Value; }			// ADC채널정보의 상태 (0:정상) 이면
         else                                   { abcntr++; abindex |= Rep5Sec[i].Status[ch].State; }	// ADC채널정보의 상태 (8:점검중, 1:비정상범위) 이면
      }

      if(ncntr >= abcntr)
      { // 정상인것의 갯수가 많으면
         avg = nsum / ncntr;
         repdata->Status[ch].State = 0;
			if(avg >= (AdcInfo[ch].Ref))          repdata->Status[ch].Operation = 1;
			//else if(avg >= (AdcInfo[ch].Ref))     repdata->Status[ch].Operation = 1;
         else                                  repdata->Status[ch].Operation = 0;
         repdata->Status[ch].Value = avg;
      }
      else
      {
         //avg = tsum / abcntr;
         avg = tsum / (ncntr + abcntr);
         if(abindex & 0x08)      repdata->Status[ch].State = 8;
         else if(abindex & 0x04) repdata->Status[ch].State = 4;
         else if(abindex & 0x02) repdata->Status[ch].State = 2;
         else                    repdata->Status[ch].State = 1;

         repdata->Status[ch].Operation = 0;
         repdata->Status[ch].Value     = avg;
      }
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            //if(E5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0)
               {
                  abindex = 1;
                  E5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  E5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  E5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
   				   printf("DATA:Update Status : %d, %d, %d\n", E5Min[i][ptr].Status.Operation,
                         E5Min[i][ptr].Status.Value, E5Min[i][ptr].Status.State);
               }
               else if(repdata->Status[ssidx & 0x7F].Operation == 1 && E5Min[i][ptr].Status.Operation != 1)
               {
                  abindex = 1;
                  E5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  E5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  E5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
                  printf("DATA:Update Status : %d, %d, %d\n", E5Min[i][ptr].Status.Operation,
                         E5Min[i][ptr].Status.Value, E5Min[i][ptr].Status.State);
               }
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            //if(F5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0)
               {
                  abindex = 1;
                  F5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  F5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  F5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
               else if(repdata->Status[ssidx & 0x7F].Operation == 1 && F5Min[i][ptr].Status.Operation != 1)
               {
                  abindex = 1;
                  F5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  F5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  F5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            //if(P5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0)
               {
                  abindex = 1;
                  P5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  P5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  P5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
               else if(repdata->Status[ssidx & 0x7F].Operation == 1 && P5Min[i][ptr].Status.Operation != 1)
               {
                  abindex = 1;
                  P5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  P5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  P5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
            }
         }
      }
   }

   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      if(CHInfo[ch].CType != 4)              // 측정항목이 A(대표전류)가 아니면
      {
         repdata->Status[ch].PStatus = 3;	   // 방지시설정상여부 : 해당없음
         continue;
      }

      if(strcmp(AdcInfo[ch].Facility, "\"null\"") == 0 || strcmp(AdcInfo[ch].Facility, "\"\"") == 0)		// 배출시설이 없으면
      {
         repdata->Status[ch].PStatus = 3;																																// 방지시설정상여부 : 해당없음(3)
         continue;
      }

      if(strcmp(AdcInfo[ch].PFacility, "\"null\"") == 0 || strcmp(AdcInfo[ch].PFacility, "\"\"") == 0)	// 방지/송풍시설이 없으면
      {
         repdata->Status[ch].PStatus = 3;																																// 방지시설정상여부 : 해당없음(3)
         continue;
      }

      if(repdata->Status[ch].Operation == 0)																														// 배출시설이 미가동이면
      {
         repdata->Status[ch].PStatus = 1;																																// 방지시설정상여부 : 정상(1)
         continue;
      }

      // ------------------------------------------------------------------------------------------------  배출시설이 가동이면
      ssidx = 0;
      for(i = 0;  i < MAX_SS;  i++)
      {
         if(LastCH[i] < ch)   ssidx++;
      
         if(LastCH[i] == MAX_CH)    break;
      }

      abindex = 0;
      for(i = FirstCH[ssidx];  i < LastCH[ssidx];  i++)
      {
         if(strcmp(AdcInfo[ch].PFacility, AdcInfo[i].Facility) == 0)          // 연관되어있는 방지시설이 있는가를 검색
         {
            abindex = 1;
            break;
         }
      }
      if(strcmp(AdcInfo[ch].PFacility, F5Min[ssidx][ptr].Info.Facility) == 0)
         abindex = 2;

      if(strcmp(AdcInfo[ch].PFacility, P5Min[ssidx][ptr].Info.Facility) == 0)
         abindex = 3;

      if(abindex == 0)                                                        // 연관되어있는 방지시설이 없으면
      {
         repdata->Status[ch].PStatus = 3;                                     // 방지시설정상여부 : 해당없음(3)
         continue;
      }

		// ----------------------------------------------------------------------------  연관되어있는 방지시설이 있으면
      if(abindex == 1)
      {
         if ( repdata->Status[i].State == 0 )
         {  // 연관되어있는 방지시설의 자료상태가 정상(0)
            if ( repdata->Status[i].Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
            }
            else if ( repdata->Status[ch].State != 0 )
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
               repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
            }
            else 
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               repdata->Status[ch].PStatus = 0; // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
         }
         else
         {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
            if ( repdata->Status[ch].State != 0 )
            {  // 배출시설이 정상 상태가 아닐?
               repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 :정상(1)
            }
            else if ( repdata->Status[i].Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               repdata->Status[ch].PStatus = 0;	// 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
            else
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 : 정상(1)
            }
         }
      }
      else if(abindex == 2)
      {
         if ( F5Min[ssidx][ptr].Status.State == 0 )
         {  // 연관되어있는 방지시설의 자료상태가 정상(0)
            if ( F5Min[ssidx][ptr].Status.Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
            }
            else if ( repdata->Status[ch].State != 0 )
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
               repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
            }
            else 
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               repdata->Status[ch].PStatus = 0; // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
         }
         else
         {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
            if ( repdata->Status[ch].State != 0 )
            {  // 배출시설이 정상 상태가 아닐?
               repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 :정상(1)
            }
            else if ( F5Min[ssidx][ptr].Status.Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               repdata->Status[ch].PStatus = 0;	// 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
            else
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 : 정상(1)
            }
         }
      }
      else if(abindex == 3)
      {
         if ( P5Min[ssidx][ptr].Status.State == 0 )
         {  // 연관되어있는 방지시설의 자료상태가 정상(0)
            if ( P5Min[ssidx][ptr].Status.Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
            }
            else if ( repdata->Status[ch].State != 0 )
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
               repdata->Status[ch].PStatus = 1; // 방지시설정상여부 : 정상(1)
            }
            else 
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               repdata->Status[ch].PStatus = 0; // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
         }
         else
         {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
            if ( repdata->Status[ch].State != 0 )
            {  // 배출시설이 정상 상태가 아닐?
               repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 :정상(1)
            }
            else if ( P5Min[ssidx][ptr].Status.Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               repdata->Status[ch].PStatus = 0;	// 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
            else
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               repdata->Status[ch].PStatus = 1;	// 방지시설정상여부 : 정상(1)
            }
         }
      }
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }

      if(abindex == 0)     // 교대에 연관된 채널이 없을때
         continue;

      if(E5Min[i][ptr].Status.Operation == 0)																														// 배출시설이 미가동이면
      {
         E5Min[i][ptr].Status.PStatus = 1;																																// 방지시설정상여부 : 정상(1)
         continue;
      }

      // ------------------------------------------------------------------------------------------------  배출시설이 가동이면
      abindex = 0;
      for(ch = FirstCH[i];  ch < LastCH[i];  ch++)
      {
         if(CHInfo[ch].CType != 4)     // 측정항목이 A(대표전류)가 아니면, 패스
            continue;

         if(strcmp(E5Min[i][ptr].Info.PFacility, AdcInfo[ch].Facility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
         {
            abindex = 1;
            break;
         }
      }

      if(strcmp(E5Min[i][ptr].Info.PFacility, F5Min[i][ptr].Info.Facility) == 0)
         abindex = 2;

      if(strcmp(E5Min[i][ptr].Info.PFacility, P5Min[i][ptr].Info.Facility) == 0)
         abindex = 3;

      if(abindex == 0)                                                        // 연관되어있는 방지시설이 없으면
      {
         E5Min[i][ptr].Status.PStatus = 3;                                     // 방지시설정상여부 : 해당없음(3)
         continue;
      }

		// ----------------------------------------------------------------------------  연관되어있는 방지시설이 있으면
      if(abindex == 1)
      {
         if ( repdata->Status[ch].State == 0 )
         {  // 연관되어있는 방지시설의 자료상태가 정상(0)
            if ( repdata->Status[ch].Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
            else if ( E5Min[i][ptr].Status.State != 0 )
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
            else 
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
         }
         else
         {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
            if ( E5Min[i][ptr].Status.State != 0 )
            {  // 배출시설이 정상 상태가 아닐?
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 :정상(1)
            }
            else if ( repdata->Status[ch].Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
            else
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
         }
      }
      else if(abindex == 2)
      {
         if ( F5Min[i][ptr].Status.State == 0 )
         {  // 연관되어있는 방지시설의 자료상태가 정상(0)
            if ( F5Min[i][ptr].Status.Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
            else if ( E5Min[i][ptr].Status.State != 0 )
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
            else 
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
         }
         else
         {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
            if ( E5Min[i][ptr].Status.State != 0 )
            {  // 배출시설이 정상 상태가 아닐?
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 :정상(1)
            }
            else if ( F5Min[ssidx][ptr].Status.Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
            else
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
         }
      }
      else if(abindex == 3)
      {
         if ( P5Min[i][ptr].Status.State == 0 )
         {  // 연관되어있는 방지시설의 자료상태가 정상(0)
            if ( P5Min[i][ptr].Status.Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
            else if ( E5Min[i][ptr].Status.State != 0 )
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
            else 
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
         }
         else
         {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
            if ( E5Min[i][ptr].Status.State != 0 )
            {  // 배출시설이 정상 상태가 아닐?
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 :정상(1)
            }
            else if ( P5Min[ssidx][ptr].Status.Operation == 1 )
            {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
               E5Min[i][ptr].Status.PStatus = 0;   // 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
            }
            else
            {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
               E5Min[i][ptr].Status.PStatus = 1;   // 방지시설정상여부 : 정상(1)
            }
         }
      }
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(F5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)     // 교대에 연관된 채널이 없을때
         F5Min[i][ptr].Status.PStatus = 3;   // 방지시설정상여부 : 해당없음(3)

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(P5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)     // 교대에 연관된 채널이 없을때
         P5Min[i][ptr].Status.PStatus = 3;   // 방지시설정상여부 : 해당없음(3)
   }

   // ------------------------------------------------------------------------------------------------------------
   // 배출시설가동유예시간 및 방지시설중지유예시간을 세팅
   // ------------------------------------------------------------------------------------------------------------
   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      if(CHInfo[ch].CType != 4)                       // 측정항목이 A(대표전류)가 아니면
         continue;

      ErunCurr[ch] = repdata->Status[ch].Operation;   // 0:미가동, 1:가동
      PrunCurr[ch] = repdata->Status[ch].Operation;   // 0:미가동, 1:가동

      ssidx = 0;
      for(i = 0;  i < MAX_SS;  i++)
      {
         if(LastCH[i] < ch)   ssidx++;
      
         if(LastCH[i] == MAX_CH)    break;
      }
		//-----------------------------------------------------------------------------------------------------------
		if ( ErunCurr[ch] == 1 )
		{
			if ( ErunPrvs[ch] == 0 )
			{	// 가동이 시작되었음
			   abindex = 0;
            for(i = FirstCH[ssidx];  i < LastCH[ssidx];  i++)
            {
               if(CHInfo[i].CType != 4)                                          // 측정항목이 A(대표전류)가 아니면
                  continue;

               if(strcmp(AdcInfo[ch].PFacility, AdcInfo[i].Facility) == 0)       // 연관되어있는 방지시설이 있는가를 검색
               {
                  abindex = 1;
                  break;
               }
            }
            if(F5Min[ssidx][ptr].Info.Type[1] == 'A')
            {
               if(strcmp(AdcInfo[ch].PFacility, F5Min[ssidx][ptr].Info.Facility) == 0)
                  abindex = 1;
            }
            if(P5Min[ssidx][ptr].Info.Type[1] == 'A')
            {
               if(strcmp(AdcInfo[ch].PFacility, P5Min[ssidx][ptr].Info.Facility) == 0)
                  abindex = 1;
            }

            if(abindex == 1)
            {
				   Eoffon[ch] = ref5ptr;
				   printf("DATA:START[%d]...Off ==> On, ref5ptr = %d\n", ch, ref5ptr);
            }

			}
		}
		ErunPrvs[ch] = ErunCurr[ch];

		//-----------------------------------------------------------------------------------------------------------
		if ( PrunCurr[ch] == 0 )
		{
			if ( PrunPrvs[ch] == 1 )
			{	// 가동이 중단되었음
			   abindex = 0;
            for(i = FirstCH[ssidx];  i < LastCH[ssidx];  i++)
            {
               if(CHInfo[i].CType != 4)                                          // 측정항목이 A(대표전류)가 아니면
                  continue;

               if(strcmp(AdcInfo[i].PFacility, AdcInfo[ch].Facility) == 0)       // 연관되어있는 방지시설이 있는가를 검색
               {
                  abindex = 1;
                  break;
               }
            }
            if(abindex == 1)
            {
   				Ponoff[i] = ref5ptr;
   				printf("DATA:STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
            }

            if(E5Min[ssidx][ptr].Info.Type[1] == 'A')
            {
               if(strcmp(AdcInfo[ch].Facility, E5Min[ssidx][ptr].Info.PFacility) == 0)
               {
                  TEonoff[ssidx] = ref5ptr;
                  printf("DATA:TR-STOP[%d]...On ==> Off, ref5ptr = %d\n", ssidx, ref5ptr);
               }
            }
			}
		}
		PrunPrvs[ch] = PrunCurr[ch];
      //-------------------------------------------------------------------------------------------------------------
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         TEErunCurr[i] = E5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
         TEPrunCurr[i] = E5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동

         if ( TEErunCurr[ch] == 1 )
         {
            if ( TEErunPrvs[ch] == 0 )
            {  // 가동이 시작되었음
               abindex = 0;
               for(ch = FirstCH[i];  ch < LastCH[i];  ch++)
               {
                  if(CHInfo[ch].CType != 4)     // 측정항목이 A(대표전류)가 아니면, 패스
                     continue;
               
                  if(strcmp(E5Min[i][ptr].Info.PFacility, AdcInfo[ch].Facility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
                  {
                     abindex = 1;
                     break;
                  }
               }
               if(strcmp(E5Min[i][ptr].Info.PFacility, F5Min[i][ptr].Info.Facility) == 0)
                  abindex = 1;
               
               if(strcmp(E5Min[i][ptr].Info.PFacility, P5Min[i][ptr].Info.Facility) == 0)
                  abindex = 1;

               if(abindex == 1)
               {
   				   TEoffon[i] = ref5ptr;
   				   printf("DATA:TRANS-START[%d]...Off ==> On, ref5ptr = %d\n", i, ref5ptr);
               }
            }
         }
         TEErunPrvs[i] = TEErunCurr[i];
      }
      //-------------------------------------------------------------------------------------------------------------

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(F5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         TFErunCurr[i] = F5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
         TFPrunCurr[i] = F5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동

   		if ( TFPrunCurr[i] == 0 )
   		{
   			if ( TFPrunPrvs[i] == 1 )
   			{	// 가동이 중단되었음
   			   abindex = 0;
               for(ch = FirstCH[i];  ch < LastCH[i];  ch++)
               {
                  if(CHInfo[ch].CType != 4)                                            // 측정항목이 A(대표전류)가 아니면
                     continue;

                  if(strcmp(F5Min[i][ptr].Info.Facility, AdcInfo[ch].PFacility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
                  {
                     abindex = 1;
                     break;
                  }
               }
               if(abindex == 1)
               {
      				Ponoff[ch] = ref5ptr;
      				printf("DATA:STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
               }
               if(E5Min[ssidx][ptr].Info.Type[1] == 'A')
               {
                  if(strcmp(E5Min[i][ptr].Info.PFacility, F5Min[i][ptr].Info.Facility) == 0)
                  {
                     TEonoff[i] = ref5ptr;
                     printf("DATA:TR-STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
                  }
               }
   			}
   		}
   		TFPrunPrvs[i] = TFPrunCurr[i];
      }
      //-------------------------------------------------------------------------------------------------------------

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(P5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         TPErunCurr[i] = P5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
         TPPrunCurr[i] = P5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
      
         if ( TPPrunCurr[i] == 0 )
         {
            if ( TPPrunPrvs[i] == 1 )
            {  // 가동이 중단되었음
               abindex = 0;
               for(ch = FirstCH[i];  ch < LastCH[i];  ch++)
               {
                  if(CHInfo[ch].CType != 4)                                            // 측정항목이 A(대표전류)가 아니면
                     continue;
      
                  if(strcmp(AdcInfo[ch].PFacility, P5Min[i][ptr].Info.Facility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
                  {
                     abindex = 1;
                     break;
                  }
               }
               if(abindex == 1)
               {
                  Ponoff[ch] = ref5ptr;
                  printf("DATA:STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
               }
               if(E5Min[ssidx][ptr].Info.Type[1] == 'A')
               {
                  if(strcmp(E5Min[i][ptr].Info.PFacility, P5Min[i][ptr].Info.Facility) == 0)
                  {
                     TEonoff[i] = ref5ptr;
                     printf("DATA:TR-STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
                  }
               }
            }
         }
         TPPrunPrvs[i] = TPPrunCurr[i];
      }
      //-------------------------------------------------------------------------------------------------------------
   }
   // ------------------------------------------------------------------------------------------------------------
   
   //-----------------------------------------------------------------------------------------------------------

	// ------------------------------------------------------------------------------------------------------------
	// 배출가동유예시간 및 방지중지유예시간을 감안하여 비정상(0) ==> 비정상유예(8,9) 변경
	// ------------------------------------------------------------------------------------------------------------
   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      if(CHInfo[ch].CType != 4)						// 측정항목이 A(대표전류)가 아니면
      {
         continue;
      }
      if(CHInfo[ch].CKind != 0)						// 배출시설이 아니면
      {
         continue;
      }

      ssidx = 0;
      for(i = 0;  i < MAX_SS;  i++)
      {
         if(LastCH[i] < ch)   ssidx++;

         if(LastCH[i] == MAX_CH)    break;
      }
      // ----------------------------------------------------------------------------------------------------------
      //if(repdata->Status[ch].PStatus == 0)			// 방지시설정상여부 : 비정상(0)
      //{
         if ( Ponoff[ch] != 288 )
         {	// 방지시설 중지시작위치가 있음
            for ( i = 0; i < stopcnt[ssidx]; i++ )
            {
               abcntr = (Ponoff[ch] + i);
               if ( abcntr > 287 ) abcntr -= 287;
               if ( abcntr == ref5ptr)
               {
                  repdata->Status[ch].PStatus = 8;	// 방지시설정상여부 : 비정상(0) ==> 비정상유예(8) 변환
               }
            }
         }
      //}
      // ----------------------------------------------------------------------------------------------------------
      //if(repdata->Status[ch].PStatus == 0)			// 방지시설정상여부 : 비정상(0)
      //{
         if ( Eoffon[ch] != 288 )
         {	// 배출시설 가동시작위치가 있음
            for ( i = 0; i < startcnt[ssidx]; i++ )
            {
               ncntr = (Eoffon[ch] + i);
               if ( ncntr > 287 ) ncntr -= 287;
               if ( ncntr == ref5ptr)
               {
                  repdata->Status[ch].PStatus = 9;	// 방지시설정상여부 : 비정상(0) ==> 비정상유예(9) 변환
               }
            }
         }
      //}
      // ----------------------------------------------------------------------------------------------------------
	}

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      // ----------------------------------------------------------------------------------------------------------
      //if(repdata->Status[ch].PStatus == 0)			// 방지시설정상여부 : 비정상(0)
      //{
         if ( TEonoff[i] != 288 )
         {	// 방지시설 중지시작위치가 있음
            for ( ch = 0;  ch < stopcnt[i];  ch++ )
            {
               abcntr = (TEonoff[i] + ch);
               if ( abcntr > 287 ) abcntr -= 287;
               if ( abcntr == ref5ptr)
               {
                  E5Min[i][ptr].Status.PStatus = 8;   // 방지시설정상여부 : 비정상(0) ==> 비정상유예(8) 변환
               }
            }
         }
      //}
      // ----------------------------------------------------------------------------------------------------------
      //if(repdata->Status[ch].PStatus == 0)    // 방지시설정상여부 : 비정상(0)
      //{
         if ( TEoffon[i] != 288 )
         {	// 배출시설 가동시작위치가 있음
            for (ch = 0;  ch < startcnt[i];  ch++ )
            {
               ncntr = (TEoffon[i] + ch);
               if ( ncntr > 287 ) ncntr -= 287;
               if ( ncntr == ref5ptr)
               {
                  E5Min[i][ptr].Status.PStatus = 9;   // 방지시설정상여부 : 비정상(0) ==> 비정상유예(9) 변환
               }
            }
         }
      //}
      // ----------------------------------------------------------------------------------------------------------
	}
	// ------------------------------------------------------------------------------------------------------------
}

#if 0
void make_5min_Tdata(int	ptr, int ref5ptr)
{
   int         i, ch, ssidx;
   REPORTData  *repdata;
   int         ncntr, abcntr, nsum, tsum, avg, abindex;

   repdata = &Rep5Min[ptr];
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(E5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0 || repdata->Status[ssidx & 0x7F].Operation == 1)
               {
                  abindex = 1;
                  E5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  E5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  E5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
   				   printf("DATA:Update Status : %d, %d, %d\n", E5Min[i][ptr].Status.Operation,
                         E5Min[i][ptr].Status.Value, E5Min[i][ptr].Status.State);
               }
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(F5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0 || repdata->Status[ssidx & 0x7F].Operation == 1)
               {
                  abindex = 1;
                  F5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  F5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  F5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P5Min[i][ptr].Trans[ch];
         if(ssidx & 0x80)
         {
            if(P5Min[i][ptr].Status.Operation == 0xFF)
            {
               if(abindex == 0 || repdata->Status[ssidx & 0x7F].Operation == 1)
               {
                  abindex = 1;
                  P5Min[i][ptr].Status.Operation = repdata->Status[ssidx & 0x7F].Operation;
                  P5Min[i][ptr].Status.Value = repdata->Status[ssidx & 0x7F].Value;
                  P5Min[i][ptr].Status.State = repdata->Status[ssidx & 0x7F].State;
               }
            }
         }
      }
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }

      if(abindex == 0)     // 교대에 연관된 채널이 없을때
         continue;

      if(E5Min[i][ptr].Status.Operation == 0)																														// 배출시설이 미가동이면
      {
         E5Min[i][ptr].Status.PStatus = 1;																																// 방지시설정상여부 : 정상(1)
         continue;
      }

      // ------------------------------------------------------------------------------------------------  배출시설이 가동이면
      abindex = 0;
      for(ch = FirstCH[ssidx];  ch < LastCH[ssidx];  ch++)
      {
         if(CHInfo[ch].CType != 4)     // 측정항목이 A(대표전류)가 아니면, 패스
            continue;

         if(strcmp(AdcInfo[ch].PFacility, E5Min[i][ptr].Info.Facility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
         {
            abindex = 1;
            break;
         }
      }

      if(strcmp(F5Min[i][ptr].Info.PFacility, E5Min[i][ptr].Info.Facility) == 0)
         abindex = 1;

      if(strcmp(P5Min[i][ptr].Info.PFacility, E5Min[i][ptr].Info.Facility) == 0)
         abindex = 1;

      if(abindex == 0)                                                        // 연관되어있는 방지시설이 없으면
      {
         E5Min[i][ptr].Status.PStatus = 3;                                     // 방지시설정상여부 : 해당없음(3)
         continue;
      }

		// ----------------------------------------------------------------------------  연관되어있는 방지시설이 있으면
      if ( E5Min[i][ptr].Status.State == 0 )
      {  // 연관되어있는 방지시설의 자료상태가 정상(0)
         if ( E5Min[i][ptr].Status.Operation == 1 )
         {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
            E5Min[i][ptr].Status.PStatus = 1;	// 방지시설정상여부 : 정상(1)
         }
         else if ( E5Min[i][ptr].Status.State != 0 )
         {  // 연관되어있는 방지시설의 가동상태가 미가동중(1) & 배출시설이 정상 상태가 아닐때
            E5Min[i][ptr].Status.PStatus = 1;	// 방지시설정상여부 : 정상(1)
         }
         else 
         {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
            E5Min[i][ptr].Status.PStatus = 0;	// 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
         }
      }
      else
      {  // 연관되어있는 방지시설의 자료상태가 비정상(1,2,4,8)
         if ( E5Min[i][ptr].Status.State != 0 )
         {  // 배출시설이 정상 상태가 아닐?
            E5Min[i][ptr].Status.PStatus = 1;	// 방지시설정상여부 :정상(1)
         }
         else if ( E5Min[i][ptr].Status.Operation == 1 )
         {  // 연관되어있는 방지시설의 가동상태가 가동중(1)
            E5Min[i][ptr].Status.PStatus = 0;	// 방지시설정상여부 : 비정상(0) 또는 비정상유예(8,9)
         }
         else
         {  // 연관되어있는 방지시설의 가동상태가 미가동중(1)
            E5Min[i][ptr].Status.PStatus = 1;	// 방지시설정상여부 : 정상(1)
         }
      }
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(F5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }

      if(abindex == 1)     // 교대에 연관된 채널이 없을때
         F5Min[i][ptr].Status.PStatus = 3;   // 방지시설정상여부 : 해당없음(3)

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(P5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      
      if(abindex == 1)     // 교대에 연관된 채널이 없을때
         P5Min[i][ptr].Status.PStatus = 3;   // 방지시설정상여부 : 해당없음(3)
   }

   // ------------------------------------------------------------------------------------------------------------
   // 배출시설가동유예시간 및 방지시설중지유예시간을 세팅
   // ------------------------------------------------------------------------------------------------------------
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E5Min[i][ptr].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }

      if(abindex == 1)
      {
         TEErunCurr[i] = E5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동
         TEPrunCurr[i] = E5Min[i][ptr].Status.Operation; // 0:미가동, 1:가동

         abindex = 0;
         for(ch = FirstCH[i];  ch < LastCH[i];  ch++)
         {
            if(CHInfo[ch].CType != 4)     // 측정항목이 A(대표전류)가 아니면, 패스
               continue;
         
            if(strcmp(AdcInfo[ch].PFacility, E5Min[i][ptr].Info.Facility) == 0)  // 연관되어있는 방지시설이 있는가를 검색
            {
               abindex = 1;
               break;
            }
         }
         
         if(strcmp(F5Min[i][ptr].Info.PFacility, E5Min[i][ptr].Info.Facility) == 0)
            abindex = 1;
         
         if(strcmp(P5Min[i][ptr].Info.PFacility, E5Min[i][ptr].Info.Facility) == 0)
            abindex = 1;

   		//-----------------------------------------------------------------------------------------------------------
   		if ( TEErunCurr[i] == 1 )
   		{
   			if ( TEErunPrvs[i] == 0 )
   			{	// 가동이 시작되었음
               if(abindex == 1)
               {
   				   TEoffon[i] = ref5ptr;
   				   printf("DATA:TRANS-START[%d]...Off ==> On, ref5ptr = %d\n", i, ref5ptr);
               }
   			}
   		}
   		TEErunPrvs[i] = TEErunCurr[i];

   		//-----------------------------------------------------------------------------------------------------------
   		if ( TEPrunCurr[i] == 0 )
   		{
   			if ( TEPrunPrvs[i] == 1 )
   			{	// 가동이 중단되었음
               if(abindex == 1)
               {
                  TPonoff[i] = ref5ptr;
                  printf("DATA:TRANS-STOP[%d]...On ==> Off, ref5ptr = %d\n", i, ref5ptr);
               }
   			}
   		}
         TEPrunPrvs[i] = TEPrunCurr[i];
      }
   //-------------------------------------------------------------------------------------------------------------
   }
   // ------------------------------------------------------------------------------------------------------------

	// ------------------------------------------------------------------------------------------------------------
	// 배출가동유예시간 및 방지중지유예시간을 감안하여 비정상(0) ==> 비정상유예(8,9) 변경
	// ------------------------------------------------------------------------------------------------------------
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      // ----------------------------------------------------------------------------------------------------------
      //if(repdata->Status[ch].PStatus == 0)			// 방지시설정상여부 : 비정상(0)
      //{
         if ( TPonoff[i] != 288 )
         {	// 방지시설 중지시작위치가 있음
            for ( ch = 0;  ch < stopcnt[i];  ch++ )
            {
               abcntr = (TPonoff[i] + ch);
               if ( abcntr > 287 ) abcntr -= 287;
               if ( abcntr == ref5ptr)
               {
                  E5Min[i][ptr].Status.PStatus = 8;   // 방지시설정상여부 : 비정상(0) ==> 비정상유예(8) 변환
               }
            }
         }
      //}
      // ----------------------------------------------------------------------------------------------------------
      //if(repdata->Status[ch].PStatus == 0)    // 방지시설정상여부 : 비정상(0)
      //{
         if ( TEoffon[i] != 288 )
         {	// 배출시설 가동시작위치가 있음
            for (ch = 0;  ch < startcnt[i];  ch++ )
            {
               ncntr = (TEoffon[i] + ch);
               if ( ncntr > 287 ) ncntr -= 287;
               if ( ncntr == ref5ptr)
               {
                  E5Min[i][ptr].Status.PStatus = 9;   // 방지시설정상여부 : 비정상(0) ==> 비정상유예(9) 변환
               }
            }
         }
      //}
      // ----------------------------------------------------------------------------------------------------------
	}
	// ------------------------------------------------------------------------------------------------------------
}
#endif

//----------------------------------------------------------------------------------------------
// 30분자료 생성 (5분자료 6개 생성후)
//----------------------------------------------------------------------------------------------
void make_30min_dataN(void)
{
  int          i, j, ch, ssidx;
  REPORTData   *repdata;
  ChimneyData  *CData;
  int          ncntr, abcntr, nsum, tsum, avg, abindex;
  
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      CData = &ChimData[i];
      repdata = &CData->Rep30Min;

      memset(&E30Min[i], 0x00, sizeof(TRANSData)); 
      memset(&F30Min[i], 0x00, sizeof(TRANSData)); 
      memset(&P30Min[i], 0x00, sizeof(TRANSData)); 

      strncpy(E30Min[i].Status.FacCode,  "     ", 5);
      strncpy(E30Min[i].Status.PFacCode, "     ", 5);
      strncpy(F30Min[i].Status.FacCode,  "     ", 5);
      strncpy(F30Min[i].Status.PFacCode, "     ", 5);
      strncpy(P30Min[i].Status.FacCode,  "     ", 5);
      strncpy(P30Min[i].Status.PFacCode, "     ", 5);
      //E30Min[i].Status.State     = 0;
      //E30Min[i].Status.Operation = 0;
      //E30Min[i].Status.Value     = 0;
      //F30Min[i].Status.State     = 0;
      //F30Min[i].Status.Operation = 0;
      //F30Min[i].Status.Value     = 0;
      //P30Min[i].Status.State     = 0;
      //P30Min[i].Status.Operation = 0;
      //P30Min[i].Status.Value     = 0;

      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         if(AdcInfoInt[ch].Type[1] == 'b')      ssidx = 0;
         else if(AdcInfoInt[ch].Type[1] == 'c') ssidx = 1;
         else if(AdcInfoInt[ch].Type[1] == 'e') ssidx = 2;
         else if(AdcInfoInt[ch].Type[1] == 'f') ssidx = 3;
         else                                   continue;

         if(AdcInfoInt[ch].Facility[1] == 'E')        E30Min[i].Trans[ssidx] = ch | 0x80;
         else if(AdcInfoInt[ch].Facility[1] == 'F')   F30Min[i].Trans[ssidx] = ch | 0x80;
         else if(AdcInfoInt[ch].Facility[1] == 'P')   P30Min[i].Trans[ssidx] = ch | 0x80;
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E30Min[i].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"\"") != 0 &&
                  strcmp(AdcInfoInt[ssidx & 0x7F].PFacility[i], "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].PFacility[i], "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&E30Min[i].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  E30Min[i].Info.Type[1] = 'A';
                  strcpy(E30Min[i].Info.PFacility, AdcInfoInt[ssidx & 0x7F].PFacility[i]);

                  strncpy(E30Min[i].Status.FacCode, &AdcInfoInt[ssidx & 0x7F].Facility[1], 5);
                  strncpy(E30Min[i].Status.PFacCode, &AdcInfoInt[ssidx & 0x7F].PFacility[i][1], 5);
               }
               else
                  E30Min[i].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfoInt[ssidx & 0x7F].Facility[1], E30Min[i].Status.FacCode, 5) != 0 ||
                  strncmp(&AdcInfoInt[ssidx & 0x7F].PFacility[i][1], E30Min[i].Status.PFacCode, 5) != 0)
                  E30Min[i].Trans[ch] = 0x00;
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F30Min[i].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&F30Min[i].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  F30Min[i].Info.Type[1] = 'A';
                  strcpy(F30Min[i].Info.PFacility, AdcInfoInt[ssidx & 0x7F].PFacility[i]);
      
                  strncpy(F30Min[i].Status.FacCode, &AdcInfoInt[ssidx & 0x7F].Facility[1], 5);
               }
               else
                  F30Min[i].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfoInt[ssidx & 0x7F].Facility[1], F30Min[i].Status.FacCode, 5) != 0)
                  F30Min[i].Trans[ch] = 0x00;
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P30Min[i].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfoInt[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&P30Min[i].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  P30Min[i].Info.Type[1] = 'A';
                  strcpy(P30Min[i].Info.PFacility, AdcInfoInt[ssidx & 0x7F].PFacility[i]);

                  strncpy(P30Min[i].Status.FacCode, &AdcInfoInt[ssidx & 0x7F].Facility[1], 5);
               }
               else
                  P30Min[i].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfoInt[ssidx & 0x7F].Facility[1], P30Min[i].Status.FacCode, 5) != 0)
                  P30Min[i].Trans[ch] = 0x00;
            }
         }
      }

      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         memset(repdata->Status[ch].FacCode, 0x00, 6);
         if(strcmp(AdcInfoInt[ch].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ch].Facility, "\"\"") != 0)
            strncpy(repdata->Status[ch].FacCode, &AdcInfoInt[ch].Facility[1], 5);
         else
            strncpy(repdata->Status[ch].FacCode, "     ", 5);

         memset(repdata->Status[ch].PFacCode, 0x00, 6);
         if(strcmp(AdcInfoInt[ch].PFacility[i], "\"null\"") != 0 && strcmp(AdcInfoInt[ch].PFacility[i], "\"\"") != 0)
            strncpy(repdata->Status[ch].PFacCode, &AdcInfoInt[ch].PFacility[i][1], 5);
         else
            strncpy(repdata->Status[ch].PFacCode, "     ", 5);
      }
	
      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if(CData->CHInfo[ch].CType == 0 || (AdcInfoInt[ch].Chimney & (1 << i)) == 0)
         { // ADC채널정보의 측정항목 (0:사용안함)
            repdata->Status[ch].State     = 0xFF;
            repdata->Status[ch].Operation = 0xFF;
            repdata->Status[ch].Value     = 0;
            continue;
         }
     
         ncntr = 0;     // 5분자료가 정상인것의 갯수
         abcntr = 0;    // 5분자료가 비정상 또는 점검중의 갯수
         nsum = 0;      // 정상자료만 합계
         tsum = 0;      // 전체 합계
         abindex = 0;   // 자료상 우선순위
         for(j = 0;  j < 6;  j++)
         {
            if(CData->Rep5Min[j].Status[ch].Operation != 0xFF)
            {
               tsum += CData->Rep5Min[j].Status[ch].Value;
               if(CData->Rep5Min[j].Status[ch].State == 0)  { ncntr++;  nsum += CData->Rep5Min[j].Status[ch].Value; }      // 5분자료의 상태 (0:정상) 이면
               else                                         { abcntr++; abindex |= CData->Rep5Min[j].Status[ch].State; }   // 5분자료의 상태 (8:점검중, 1:비정상범위) 이면
            }
         }
     
         if(ncntr >= abcntr)
         { // 정상인것의 갯수가 많으면
            avg = nsum / ncntr;
            repdata->Status[ch].State = 0;
            repdata->Status[ch].Value = avg;
         }
         else
         {
            //avg = tsum / abcntr;
            avg = tsum / (ncntr + abcntr);
            if(abindex & 0x08)      repdata->Status[ch].State = 8;
            else if(abindex & 0x04) repdata->Status[ch].State = 4;
            else if(abindex & 0x02) repdata->Status[ch].State = 2;
            else                    repdata->Status[ch].State = 1;
     
            repdata->Status[ch].Value     = avg;
         }
         repdata->Status[ch].Operation = 0;
         for(j = 0;  j < 6;  j++)
         {
            if(CData->Rep5Min[j].Status[ch].Operation != 0xFF)
        	      repdata->Status[ch].Operation += CData->Rep5Min[j].Status[ch].Operation;
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E30Min[i].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         ncntr = 0;     // 5분자료가 정상인것의 갯수
         abcntr = 0;    // 5분자료가 비정상 또는 점검중의 갯수
         nsum = 0;      // 정상자료만 합계
         tsum = 0;      // 전체 합계
         abindex = 0;   // 자료상 우선순위
         for(ch = 0;  ch < 6;  ch++)
         {
            if(E5Min[i][ch].Status.State != 0xFF)
            {
               tsum += E5Min[i][ch].Status.Value;
               if(E5Min[i][ch].Status.State == 0)  { ncntr++;  nsum += E5Min[i][ch].Status.Value; }      // 5분자료의 상태 (0:정상) 이면
               else                                { abcntr++; abindex |= E5Min[i][ch].Status.State; }   // 5분자료의 상태 (8:점검중, 1:비정상범위) 이면
            }
         }
         if(ncntr >= abcntr)
         { // 정상인것의 갯수가 많으면
            avg = nsum / ncntr;
            E30Min[i].Status.State = 0;
            E30Min[i].Status.Value = avg;
         }
         else
         {
            avg = tsum / (ncntr + abcntr);
            if(abindex & 0x08)      E30Min[i].Status.State = 8;
            else if(abindex & 0x04) E30Min[i].Status.State = 4;
            else if(abindex & 0x02) E30Min[i].Status.State = 2;
            else                    E30Min[i].Status.State = 1;

            E30Min[i].Status.Value = avg;
         }
         E30Min[i].Status.Operation = 0;
         for(ch = 0;  ch < 6;  ch++)
         {
            if(E5Min[i][ch].Status.Operation != 0xFF)
               E30Min[i].Status.Operation += E5Min[i][ch].Status.Operation;
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(F30Min[i].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         ncntr = 0;     // 5분자료가 정상인것의 갯수
         abcntr = 0;    // 5분자료가 비정상 또는 점검중의 갯수
         nsum = 0;      // 정상자료만 합계
         tsum = 0;      // 전체 합계
         abindex = 0;   // 자료상 우선순위
         for(ch = 0;  ch < 6;  ch++)
         {
            if(F5Min[i][ch].Status.State != 0xFF)
            {
               tsum += F5Min[i][ch].Status.Value;
               if(F5Min[i][ch].Status.State == 0)   { ncntr++;  nsum += F5Min[i][ch].Status.Value; }      // 5분자료의 상태 (0:정상) 이면
               else                                 { abcntr++; abindex |= F5Min[i][ch].Status.State; }   // 5분자료의 상태 (8:점검중, 1:비정상범위) 이면
            }
         }
         if(ncntr >= abcntr)
         { // 정상인것의 갯수가 많으면
            avg = nsum / ncntr;
            F30Min[i].Status.State = 0;
            F30Min[i].Status.Value = avg;
         }
         else
         {
            avg = tsum / (ncntr + abcntr);
            if(abindex & 0x08)      F30Min[i].Status.State = 8;
            else if(abindex & 0x04) F30Min[i].Status.State = 4;
            else if(abindex & 0x02) F30Min[i].Status.State = 2;
            else                    F30Min[i].Status.State = 1;

            F30Min[i].Status.Value = avg;
         }
         F30Min[i].Status.Operation = 0;
         for(ch = 0;  ch < 6;  ch++)
         {
            if(F5Min[i][ch].Status.Operation != 0xFF)
               F30Min[i].Status.Operation += F5Min[i][ch].Status.Operation;
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(P30Min[i].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         ncntr = 0;     // 5분자료가 정상인것의 갯수
         abcntr = 0;    // 5분자료가 비정상 또는 점검중의 갯수
         nsum = 0;      // 정상자료만 합계
         tsum = 0;      // 전체 합계
         abindex = 0;   // 자료상 우선순위
         for(ch = 0;  ch < 6;  ch++)
         {
            if(P5Min[i][ch].Status.State != 0xFF)
            {
               tsum += P5Min[i][ch].Status.Value;
               if(P5Min[i][ch].Status.State == 0)   { ncntr++;  nsum += P5Min[i][ch].Status.Value; }      // 5분자료의 상태 (0:정상) 이면
               else                                 { abcntr++; abindex |= P5Min[i][ch].Status.State; }   // 5분자료의 상태 (8:점검중, 1:비정상범위) 이면
            }
         }
         if(ncntr >= abcntr)
         { // 정상인것의 갯수가 많으면
            avg = nsum / ncntr;
            P30Min[i].Status.State = 0;
            P30Min[i].Status.Value = avg;
         }
         else
         {
            avg = tsum / (ncntr + abcntr);
            if(abindex & 0x08)      P30Min[i].Status.State = 8;
            else if(abindex & 0x04) P30Min[i].Status.State = 4;
            else if(abindex & 0x02) P30Min[i].Status.State = 2;
            else                    P30Min[i].Status.State = 1;
      
            P30Min[i].Status.Value = avg;
         }
         P30Min[i].Status.Operation = 0;
         for(ch = 0;  ch < 6;  ch++)
         {
            if(P5Min[i][ch].Status.Operation != 0xFF)
               P30Min[i].Status.Operation += P5Min[i][ch].Status.Operation;
         }
      }

      for(ch = 0;  ch < MAX_CH;  ch++)
      {
         if(CData->CHInfo[ch].CType != 4)    // 측정항목이 A(대표전류)가 아니면
         {
            repdata->Status[ch].PStatus = 3; // 방지시설정상여부 : 해당없음
            continue;
         }

         if(strcmp(AdcInfoInt[ch].Facility, "\"null\"") == 0 || strcmp(AdcInfoInt[ch].Facility, "\"\"") == 0)     // 배출시설이 없으면
         {
            repdata->Status[ch].PStatus = 3;                                                                      // 방지시설정상여부 : 해당없음(3)
            continue;
         }

         if(strcmp(AdcInfoInt[ch].PFacility[i], "\"null\"") == 0 || strcmp(AdcInfoInt[ch].PFacility[i], "\"\"") == 0)   // 방지/송풍시설이 없으면
         {
            repdata->Status[ch].PStatus = 3;                                                                            // 방지시설정상여부 : 해당없음(3)
            continue;
         }

         nsum = 0;
         ncntr = 0;
         abcntr = 0;
         abindex = 0;
         for(j = 0;  j < 6;  j++)
         {
            if(CData->Rep5Min[j].Status[ch].Operation != 0xFF)
            {
               nsum++;
               if ( CData->Rep5Min[j].Status[ch].PStatus == 1 )      { ncntr++; }                  // 정상 갯수
               else if ( CData->Rep5Min[j].Status[ch].PStatus == 0 ) { abcntr++; }                 // 비정상 갯수
               else if ( CData->Rep5Min[j].Status[ch].PStatus == 8 ) { abcntr++; abindex |= 0x01;} // 비정상 갯수, 비정상 우선순위
               else if ( CData->Rep5Min[j].Status[ch].PStatus == 9 ) { abcntr++; abindex |= 0x02;} // 비정상 갯수, 비정상 우선순위
            }
         }

         if ( ncntr == nsum && abcntr == 0 )
         {
            repdata->Status[ch].PStatus = 1;                            // 정상
         }
         else
         {
            if ( abindex & 0x02 )      repdata->Status[ch].PStatus = 9; // 비정상유예(9)
            else if ( abindex & 0x01 ) repdata->Status[ch].PStatus = 8; // 비정상유예(8)
            else                       repdata->Status[ch].PStatus = 0; // 비정상(0)
         }
         //printf("Make30Min Data [%d] : State = %d, Operation = %d, PStatus = %d, FacCode = %s, PFacCode = %s, Value = %d\n", ch,
         //        repdata->Status[ch].State, repdata->Status[ch].Operation, repdata->Status[ch].PStatus, 
         //        repdata->Status[ch].FacCode, repdata->Status[ch].PFacCode, repdata->Status[ch].Value);
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E30Min[i].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         //printf("시설코드 = %s & %s\n", E30Min[i].Status.FacCode, E30Min[i].Status.PFacCode);
         if(strncmp(E30Min[i].Status.FacCode, "     ", 5) == 0)         // 시설코드가 없으면
         {
            E30Min[i].Status.PStatus = 3;                               // 방지시설정상여부 : 해당없음(3)
         }
         else if(strncmp(E30Min[i].Status.PFacCode, "     ", 5) == 0)   // 방지/송풍시설이 없으면
         {
            E30Min[i].Status.PStatus = 3;                               // 방지시설정상여부 : 해당없음(3)
         }
         else
         {
            ncntr = 0;
            nsum = 0;
            abcntr = 0;
            abindex = 0;
            for(ch = 0;  ch < 6;  ch++)
            {
               if(E5Min[i][ch].Status.Operation != 0xFF)
               {
                  nsum++;
                  if ( E5Min[i][ch].Status.PStatus == 1 )      { ncntr++; }                  // 정상 갯수
                  else if ( E5Min[i][ch].Status.PStatus == 0 ) { abcntr++; }                 // 비정상 갯수
                  else if ( E5Min[i][ch].Status.PStatus == 8 ) { abcntr++; abindex |= 0x01;} // 비정상 갯수, 비정상 우선순위
                  else if ( E5Min[i][ch].Status.PStatus == 9 ) { abcntr++; abindex |= 0x02;} // 비정상 갯수, 비정상 우선순위
               }
            }
            if ( ncntr == nsum && abcntr == 0 )
            {
               E30Min[i].Status.PStatus = 1; // 정상
            }
            else
            {
               if ( abindex & 0x02 )      E30Min[i].Status.PStatus = 9; // 비정상유예(9)
               else if ( abindex & 0x01 ) E30Min[i].Status.PStatus = 8; // 비정상유예(8)
               else                       E30Min[i].Status.PStatus = 0; // 비정상(0)
            }
         }
      }

      F30Min[i].Status.PStatus = 3;
      P30Min[i].Status.PStatus = 3;
   }
}

void make_30min_data(void)
{
  int          i, ch, ssidx;
  REPORTData   *repdata;
  int          ncntr, abcntr, nsum, tsum, avg, abindex;
  
   if(GW_Type >= 0x80)
   {
      make_30min_dataN( );
      return;
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      memset(&E30Min[i], 0x00, sizeof(TRANSData)); 
      memset(&F30Min[i], 0x00, sizeof(TRANSData)); 
      memset(&P30Min[i], 0x00, sizeof(TRANSData)); 

      strncpy(E30Min[i].Status.FacCode,  "     ", 5);
      strncpy(E30Min[i].Status.PFacCode, "     ", 5);
      strncpy(F30Min[i].Status.FacCode,  "     ", 5);
      strncpy(F30Min[i].Status.PFacCode, "     ", 5);
      strncpy(P30Min[i].Status.FacCode,  "     ", 5);
      strncpy(P30Min[i].Status.PFacCode, "     ", 5);
      //E30Min[i].Status.State     = 0;
      //E30Min[i].Status.Operation = 0;
      //E30Min[i].Status.Value     = 0;
      //F30Min[i].Status.State     = 0;
      //F30Min[i].Status.Operation = 0;
      //F30Min[i].Status.Value     = 0;
      //P30Min[i].Status.State     = 0;
      //P30Min[i].Status.Operation = 0;
      //P30Min[i].Status.Value     = 0;

      for(ch = FirstCH[i];  ch < LastCH[i];  ch++)
      {
         if(AdcInfo[ch].Type[1] == 'b')      ssidx = 0;
         else if(AdcInfo[ch].Type[1] == 'c') ssidx = 1;
         else if(AdcInfo[ch].Type[1] == 'e') ssidx = 2;
         else if(AdcInfo[ch].Type[1] == 'f') ssidx = 3;
         else                                continue;

         if(AdcInfo[ch].Facility[1] == 'E')        E30Min[i].Trans[ssidx] = ch | 0x80;
         else if(AdcInfo[ch].Facility[1] == 'F')   F30Min[i].Trans[ssidx] = ch | 0x80;
         else if(AdcInfo[ch].Facility[1] == 'P')   P30Min[i].Trans[ssidx] = ch | 0x80;
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = E30Min[i].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0 &&
                  strcmp(AdcInfo[ssidx & 0x7F].PFacility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].PFacility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&E30Min[i].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  E30Min[i].Info.Type[1] = 'A';

                  strncpy(E30Min[i].Status.FacCode, &AdcInfo[ssidx & 0x7F].Facility[1], 5);
                  strncpy(E30Min[i].Status.PFacCode, &AdcInfo[ssidx & 0x7F].PFacility[1], 5);
               }
               else
                  E30Min[i].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfo[ssidx & 0x7F].Facility[1], E30Min[i].Status.FacCode, 5) != 0 ||
                  strncmp(&AdcInfo[ssidx & 0x7F].PFacility[1], E30Min[i].Status.PFacCode, 5) != 0)
                  E30Min[i].Trans[ch] = 0x00;
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = F30Min[i].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&F30Min[i].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  F30Min[i].Info.Type[1] = 'A';
      
                  strncpy(F30Min[i].Status.FacCode, &AdcInfo[ssidx & 0x7F].Facility[1], 5);
               }
               else
                  F30Min[i].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfo[ssidx & 0x7F].Facility[1], F30Min[i].Status.FacCode, 5) != 0)
                  F30Min[i].Trans[ch] = 0x00;
            }
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         ssidx = P30Min[i].Trans[ch];
         if(ssidx & 0x80)
         {
            if(abindex == 0)
            {
               if(strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ssidx & 0x7F].Facility, "\"\"") != 0)
               {
                  abindex = 1;
                  memcpy(&P30Min[i].Info, &AdcInfo[ssidx & 0x7F], sizeof(ADC_Info));
                  P30Min[i].Info.Type[1] = 'A';
      
                  strncpy(P30Min[i].Status.FacCode, &AdcInfo[ssidx & 0x7F].Facility[1], 5);
               }
               else
                  P30Min[i].Trans[ch] = 0x00;
            }
            else
            {
               if(strncmp(&AdcInfo[ssidx & 0x7F].Facility[1], P30Min[i].Status.FacCode, 5) != 0)
                  P30Min[i].Trans[ch] = 0x00;
            }
         }
      }
   }

   repdata = &Rep30Min;
   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      memset(repdata->Status[ch].FacCode, 0x00, 6);
      if(strcmp(AdcInfo[ch].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ch].Facility, "\"\"") != 0)
         strncpy(repdata->Status[ch].FacCode, &AdcInfo[ch].Facility[1], 5);
      else
         strncpy(repdata->Status[ch].FacCode, "     ", 5);

      memset(repdata->Status[ch].PFacCode, 0x00, 6);
      if(strcmp(AdcInfo[ch].PFacility, "\"null\"") != 0 && strcmp(AdcInfo[ch].PFacility, "\"\"") != 0)
         strncpy(repdata->Status[ch].PFacCode, &AdcInfo[ch].PFacility[1], 5);
      else
         strncpy(repdata->Status[ch].PFacCode, "     ", 5);
   }
	
   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      if(CHInfo[ch].CType == 0)
      { // ADC채널정보의 측정항목 (0:사용안함)
         repdata->Status[ch].State     = 0xFF;
         repdata->Status[ch].Operation = 0xFF;
         repdata->Status[ch].Value     = 0;
         continue;
      }
  
      ncntr = 0;     // 5분자료가 정상인것의 갯수
      abcntr = 0;    // 5분자료가 비정상 또는 점검중의 갯수
      nsum = 0;      // 정상자료만 합계
      tsum = 0;      // 전체 합계
      abindex = 0;   // 자료상 우선순위
      for(i = 0;  i < 6;  i++)
      {
         if(Rep5Min[i].Status[ch].Operation != 0xFF)
         {
            tsum += Rep5Min[i].Status[ch].Value;
            if(Rep5Min[i].Status[ch].State == 0)   { ncntr++;  nsum += Rep5Min[i].Status[ch].Value; }     // 5분자료의 상태 (0:정상) 이면
            else                                   { abcntr++; abindex |= Rep5Min[i].Status[ch].State; }  // 5분자료의 상태 (8:점검중, 1:비정상범위) 이면
         }
      }
  
      if(ncntr >= abcntr)
      { // 정상인것의 갯수가 많으면
         avg = nsum / ncntr;
         repdata->Status[ch].State = 0;
         //if(CHInfo[ch].CType == 4 && avg >= (AdcInfo[ch].Ref))          repdata->Status[ch].Operation = 1;
         //else if(CHInfo[ch].CType == 5 && avg >= (AdcInfo[ch].Ref))     repdata->Status[ch].Operation = 1;
         //else                                                           repdata->Status[ch].Operation = 0;
         repdata->Status[ch].Value = avg;
      }
      else
      {
         //avg = tsum / abcntr;
         avg = tsum / (ncntr + abcntr);
         if(abindex & 0x08)      repdata->Status[ch].State = 8;
         else if(abindex & 0x04) repdata->Status[ch].State = 4;
         else if(abindex & 0x02) repdata->Status[ch].State = 2;
         else                    repdata->Status[ch].State = 1;
  
         //repdata->Status[ch].Operation = 0;
         repdata->Status[ch].Value     = avg;
      }
      //repdata->Status[ch].Operation = ncntr;
      repdata->Status[ch].Operation = 0;
      for(i = 0;  i < 6;  i++)
      {
         if(Rep5Min[i].Status[ch].Operation != 0xFF)
     	      repdata->Status[ch].Operation += Rep5Min[i].Status[ch].Operation;
      }
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;
  
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E30Min[i].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         ncntr = 0;		// 5분자료가 정상인것의 갯수
         abcntr = 0;	// 5분자료가 비정상 또는 점검중의 갯수
         nsum = 0;		// 정상자료만 합계
         tsum = 0;		// 전체 합계
         abindex = 0;	// 자료상 우선순위
         for(ch = 0;  ch < 6;  ch++)
         {
            if(E5Min[i][ch].Status.State != 0xFF)
            {
               tsum += E5Min[i][ch].Status.Value;
               if(E5Min[i][ch].Status.State == 0)  { ncntr++;  nsum += E5Min[i][ch].Status.Value; }      // 5분자료의 상태 (0:정상) 이면
               else                                { abcntr++; abindex |= E5Min[i][ch].Status.State; }   // 5분자료의 상태 (8:점검중, 1:비정상범위) 이면
            }
         }
         if(ncntr >= abcntr)
         { // 정상인것의 갯수가 많으면
            avg = nsum / ncntr;
            E30Min[i].Status.State = 0;
            E30Min[i].Status.Value = avg;
         }
         else
         {
            avg = tsum / (ncntr + abcntr);
            if(abindex & 0x08)      E30Min[i].Status.State = 8;
            else if(abindex & 0x04) E30Min[i].Status.State = 4;
            else if(abindex & 0x02) E30Min[i].Status.State = 2;
            else                    E30Min[i].Status.State = 1;

            E30Min[i].Status.Value = avg;
         }
         E30Min[i].Status.Operation = 0;
         for(ch = 0;  ch < 6;  ch++)
         {
            if(E5Min[i][ch].Status.Operation != 0xFF)
               E30Min[i].Status.Operation += E5Min[i][ch].Status.Operation;
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(F30Min[i].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         ncntr = 0;     // 5분자료가 정상인것의 갯수
         abcntr = 0; // 5분자료가 비정상 또는 점검중의 갯수
         nsum = 0;      // 정상자료만 합계
         tsum = 0;      // 전체 합계
         abindex = 0;   // 자료상 우선순위
         for(ch = 0;  ch < 6;  ch++)
         {
            if(F5Min[i][ch].Status.State != 0xFF)
            {
               tsum += F5Min[i][ch].Status.Value;
               if(F5Min[i][ch].Status.State == 0)   { ncntr++;  nsum += F5Min[i][ch].Status.Value; }      // 5분자료의 상태 (0:정상) 이면
               else                                 { abcntr++; abindex |= F5Min[i][ch].Status.State; }   // 5분자료의 상태 (8:점검중, 1:비정상범위) 이면
            }
         }
         if(ncntr >= abcntr)
         { // 정상인것의 갯수가 많으면
            avg = nsum / ncntr;
            F30Min[i].Status.State = 0;
            F30Min[i].Status.Value = avg;
         }
         else
         {
            avg = tsum / (ncntr + abcntr);
            if(abindex & 0x08)      F30Min[i].Status.State = 8;
            else if(abindex & 0x04) F30Min[i].Status.State = 4;
            else if(abindex & 0x02) F30Min[i].Status.State = 2;
            else                    F30Min[i].Status.State = 1;

            F30Min[i].Status.Value = avg;
         }
         F30Min[i].Status.Operation = 0;
         for(ch = 0;  ch < 6;  ch++)
         {
            if(F5Min[i][ch].Status.Operation != 0xFF)
               F30Min[i].Status.Operation += F5Min[i][ch].Status.Operation;
         }
      }

      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(P30Min[i].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         ncntr = 0;     // 5분자료가 정상인것의 갯수
         abcntr = 0; // 5분자료가 비정상 또는 점검중의 갯수
         nsum = 0;      // 정상자료만 합계
         tsum = 0;      // 전체 합계
         abindex = 0;   // 자료상 우선순위
         for(ch = 0;  ch < 6;  ch++)
         {
            if(P5Min[i][ch].Status.State != 0xFF)
            {
               tsum += P5Min[i][ch].Status.Value;
               if(P5Min[i][ch].Status.State == 0)   { ncntr++;  nsum += P5Min[i][ch].Status.Value; }      // 5분자료의 상태 (0:정상) 이면
               else                                 { abcntr++; abindex |= P5Min[i][ch].Status.State; }   // 5분자료의 상태 (8:점검중, 1:비정상범위) 이면
            }
         }
         if(ncntr >= abcntr)
         { // 정상인것의 갯수가 많으면
            avg = nsum / ncntr;
            P30Min[i].Status.State = 0;
            P30Min[i].Status.Value = avg;
         }
         else
         {
            avg = tsum / (ncntr + abcntr);
            if(abindex & 0x08)      P30Min[i].Status.State = 8;
            else if(abindex & 0x04) P30Min[i].Status.State = 4;
            else if(abindex & 0x02) P30Min[i].Status.State = 2;
            else                    P30Min[i].Status.State = 1;
      
            P30Min[i].Status.Value = avg;
         }
         P30Min[i].Status.Operation = 0;
         for(ch = 0;  ch < 6;  ch++)
         {
            if(P5Min[i][ch].Status.Operation != 0xFF)
               P30Min[i].Status.Operation += P5Min[i][ch].Status.Operation;
         }
      }
   }

   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      if(CHInfo[ch].CType != 4)						// 측정항목이 A(대표전류)가 아니면
      {
         repdata->Status[ch].PStatus = 3;	// 방지시설정상여부 : 해당없음
         continue;
      }

      if(strcmp(AdcInfo[ch].Facility, "\"null\"") == 0 || strcmp(AdcInfo[ch].Facility, "\"\"") == 0)		  // 배출시설이 없으면
      {
         repdata->Status[ch].PStatus = 3;                                                                   // 방지시설정상여부 : 해당없음(3)
         continue;
      }

      if(strcmp(AdcInfo[ch].PFacility, "\"null\"") == 0 || strcmp(AdcInfo[ch].PFacility, "\"\"") == 0)		// 방지/송풍시설이 없으면
      {
         repdata->Status[ch].PStatus = 3;                                                                   // 방지시설정상여부 : 해당없음(3)
         continue;
      }

      nsum = 0;
      ncntr = 0;
      abcntr = 0;
      abindex = 0;
      for(i = 0;  i < 6;  i++)
      {
         if(Rep5Min[i].Status[ch].Operation != 0xFF)
         {
            nsum++;
            if ( Rep5Min[i].Status[ch].PStatus == 1 )       { ncntr++; }                  // 정상 갯수
            else if ( Rep5Min[i].Status[ch].PStatus == 0 )  { abcntr++; }                 // 비정상 갯수
            else if ( Rep5Min[i].Status[ch].PStatus == 8 )  { abcntr++; abindex |= 0x01;} // 비정상 갯수, 비정상 우선순위
            else if ( Rep5Min[i].Status[ch].PStatus == 9 )  { abcntr++; abindex |= 0x02;}	// 비정상 갯수, 비정상 우선순위
         }
      }

      if ( ncntr == nsum && abcntr == 0 )
      {
         repdata->Status[ch].PStatus = 1;	// 정상
      }
      else
      {
         if ( abindex & 0x02 )      repdata->Status[ch].PStatus = 9;	// 비정상유예(9)
         else if ( abindex & 0x01 ) repdata->Status[ch].PStatus = 8;	// 비정상유예(8)
         else                       repdata->Status[ch].PStatus = 0;	// 비정상(0)
      }
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;
  
      abindex = 0;
      for(ch = 0;  ch < 4;  ch++)
      {
         if(E30Min[i].Trans[ch] & 0x80)
         {
            abindex = 1;
            break;
         }
      }
      if(abindex == 1)
      {
         //printf("시설코드 = %s & %s\n", E30Min[i].Status.FacCode, E30Min[i].Status.PFacCode);
         if(strncmp(E30Min[i].Status.FacCode, "     ", 5) == 0)   // 시설코드가 없으면
         {
            E30Min[i].Status.PStatus = 3;                                                                                                // 방지시설정상여부 : 해당없음(3)
         }
         else if(strncmp(E30Min[i].Status.PFacCode, "     ", 5) == 0)  // 방지/송풍시설이 없으면
         {
            E30Min[i].Status.PStatus = 3;                                                                                                 // 방지시설정상여부 : 해당없음(3)
         }
         else
         {
            ncntr = 0;
            nsum = 0;
            abcntr = 0;
            abindex = 0;
            for(ch = 0;  ch < 6;  ch++)
            {
               if(E5Min[i][ch].Status.Operation != 0xFF)
               {
                  nsum++;
                  if ( E5Min[i][ch].Status.PStatus == 1 )      { ncntr++; }                  // 정상 갯수
                  else if ( E5Min[i][ch].Status.PStatus == 0 ) { abcntr++; }                 // 비정상 갯수
                  else if ( E5Min[i][ch].Status.PStatus == 8 ) { abcntr++; abindex |= 0x01;} // 비정상 갯수, 비정상 우선순위
                  else if ( E5Min[i][ch].Status.PStatus == 9 ) { abcntr++; abindex |= 0x02;} // 비정상 갯수, 비정상 우선순위
               }
            }
            if ( ncntr == nsum && abcntr == 0 )
            {
               E30Min[i].Status.PStatus = 1; // 정상
            }
            else
            {
               if ( abindex & 0x02 )      E30Min[i].Status.PStatus = 9; // 비정상유예(9)
               else if ( abindex & 0x01 ) E30Min[i].Status.PStatus = 8; // 비정상유예(8)
               else                       E30Min[i].Status.PStatus = 0; // 비정상(0)
            }
         }
      }

      F30Min[i].Status.PStatus = 3;
      P30Min[i].Status.PStatus = 3;
   }
}

int	Calc_0_287(int Hour, int Minute)
{
	int	ret;

   if(Hour >= 24)    Hour = 0;
   ret = Hour * 12;

   if(Minute >= 60)  Minute = 0;
   ret += (Minute / 5);

	return ret;
}

int	Calc_0_47(int Hour, int Minute)
{
	int	ret;

   if(Hour >= 24)    Hour = 0;
   ret = Hour * 2;

   if(Minute >= 60)  Minute = 0;
   ret += (Minute / 30);

	return ret;
}

time_t	goback72hours(time_t ticks)
{
   struct tm   *lt_tmp;
   time_t      ticks_tmp;

   ticks_tmp = ticks;

   //printf("CLIENTA:Go back 72-hours\n");
   lt_tmp = localtime(&ticks_tmp);
   ticks_tmp -= lt_tmp->tm_sec;
   lt_tmp = localtime(&ticks_tmp);

   if((lt_tmp->tm_min%5) != 0)
   {
      int   i;

      i = lt_tmp->tm_min / 5;
      ticks_tmp -= ((lt_tmp->tm_min - 5*i) * 60);
   }

   lt_tmp = localtime(&ticks_tmp);
   ticks_tmp -= (72 * 60 * 60);
   lt_tmp = localtime(&ticks_tmp);

   return ticks_tmp;
}

time_t goback30days(time_t ticks)
{
   struct tm   *lt_tmp;
   time_t      ticks_tmp;

   ticks_tmp = ticks;

   lt_tmp = localtime(&ticks_tmp);
   ticks_tmp -= lt_tmp->tm_sec;
   lt_tmp = localtime(&ticks_tmp);

   if((lt_tmp->tm_min%5) != 0)
   {
      int   i;

      i = lt_tmp->tm_min / 5;
      ticks_tmp -= ((lt_tmp->tm_min - 5*i) * 60);
   }

   lt_tmp = localtime(&ticks_tmp);
   ticks_tmp -= (720 * 60 * 60);
   lt_tmp = localtime(&ticks_tmp);

   return ticks_tmp;
}

void write_12345_file(int code, char *file_name)
{
   FILE	*fp = NULL;

   fp = fopen(file_name, "r+");
   if ( fp != NULL )
   {
      fseek(fp, 0, SEEK_SET);
      code = code + '0';   // 1 : ACK 수신, 2 : NACK 수신, 3 : 응답없음, 4 : 서버와 연결 끊어짐, 5 : 기타
      fwrite( &code, sizeof(char), 1, fp );
      fclose(fp);
   }
}

void write_bcdef_file(int code, char *file_name)
{
   FILE	*fp = NULL;

   fp = fopen(file_name, "r+");
   if ( fp != NULL )
   {
      fseek(fp, 0, SEEK_SET);
      code = code + 'A';   // 'B' : ACK 수신, 'C' : NACK 수신, 'D' : 응답없음, 'E' : 서버와 연결 끊어짐, 'F' : 기타
      fwrite( &code, sizeof(char), 1, fp );
      fclose(fp);
   }
}

int send_check_ACKA(int sockfd, char *sendbuff, int sendbyte)
{
   int      i, num, result, scnt1, scnt2;
   char     readbuff[128];
   time_t   ticks_send, ticks_ack;
   uint16_t crc;

   crc = crc16(sendbuff, sendbyte - 2);
   sendbuff[sendbyte-2] = (char)(crc >> 8);
   sendbuff[sendbyte-1] = (char)(crc & 0xff);

   printf("CLIENTA:send_buf = ");
   for ( i = 0; i < (sendbyte - 2); i++ )
   {
      if(sendbuff[i] < 0x80)  printf("%c", sendbuff[i]);
      else                    printf("0x%2X ", sendbuff[i]);
   }
   printf("0x%02X,", sendbuff[sendbyte - 2]);
   printf("0x%02X",  sendbuff[sendbyte - 1]);
   printf("\n");

   result = 0xFF;
   for(i = 0;  i < 2;  i++)
   {
      scnt1 = 0; scnt2 = 0;
      while (scnt2 < sendbyte)
      {
         scnt1 = write(sockfd, (sendbuff + scnt2), sendbyte);
         scnt2 += scnt1;
      }

      printf("CLIENTA:send to server & wait ACK/NAK\n");
      // 1,st 30초 동안 ACK/NAK를 기다림 시작 ====================
      ticks_send = time(NULL) + TIMEGAP;	// (KST)
      while (1)
      {	// 30초 동안 ACK/NAK를 기다림
         num = recv(sockfd, readbuff, sizeof(readbuff), MSG_DONTWAIT);
         if(num >= 0)
            printf("ACK[%d]=%x\n", num, readbuff[0]);
         //printf("CLIENTA:num = %d\n", num);
         if ( num == 1 )
         {	// 서버로 부터 수신함
            if ( readbuff[0] == 0x06 )
            {
               printf("CLIENTA:received ACK\n");
               return 1;
            }
            else if ( readbuff[0] == 0x15 )
            {
               printf("CLIENTA:received NAK\n");

               if(result == 2)
                  return 2;
               else if(result == 0xFF)
                  result = 2;
               else
                  result = 3;
               break;
            }
         }
         else if ( num == 0 )
         {	// 서버와 연결이 끊어짐
            printf("CLIENTA:disconnected by server\n");
            result = 4;
            return result;
         }

         ticks_ack = time(NULL) + TIMEGAP;	// (KST)
         if ( ticks_ack >= (ticks_send + 30) )
         {
            printf("CLIENTA:no response from server\n");

            result = 3;
            break;
         }
      }
   }

   return result;
}

int send_check_ACKB(int sockfd, char *sendbuff, int sendbyte)
{
   int      i, num, result, scnt1, scnt2;
   char     readbuff[128];
   time_t   ticks_send, ticks_ack;
   uint16_t crc;

   crc = crc16(sendbuff, sendbyte - 2);
   sendbuff[sendbyte-2] = (char)(crc >> 8);
   sendbuff[sendbyte-1] = (char)(crc & 0xff);

   printf("CLIENTB:send_buf = ");
   for ( i = 0; i < (sendbyte - 2); i++ )
   {
      if(sendbuff[i] < 0x80)  printf("%c", sendbuff[i]);
      else                    printf("0x%2X ", sendbuff[i]);
   }
   printf("0x%02X,", sendbuff[sendbyte - 2]);
   printf("0x%02X",  sendbuff[sendbyte - 1]);
   printf("\n");

   result = 0xFF;
   for(i = 0;  i < 2;  i++)
   {
      scnt1 = 0; scnt2 = 0;
      while (scnt2 < sendbyte)
      {
         scnt1 = write(sockfd, (sendbuff + scnt2), sendbyte);
         scnt2 += scnt1;
      }

      printf("CLIENTB:send to server & wait ACK/NAK\n");
      // 1,st 30초 동안 ACK/NAK를 기다림 시작 ====================
      ticks_send = time(NULL) + TIMEGAP;	// (KST)
      while (1)
      {	// 30초 동안 ACK/NAK를 기다림
         num = recv(sockfd, readbuff, sizeof(readbuff), MSG_DONTWAIT);
         if(num >= 0)
            printf("ACK[%d]=%x\n", num, readbuff[0]);
         //printf("CLIENTA:num = %d\n", num);
         if ( num == 1 )
         {	// 서버로 부터 수신함
            if ( readbuff[0] == 0x06 )
            {
               printf("CLIENTB:received ACK\n");
               return 1;
            }
            else if ( readbuff[0] == 0x15 )
            {
               printf("CLIENTB:received NAK\n");

               if(result == 2)
                  return 2;
               else if(result == 0xFF)
                  result = 2;
               else
                  result = 3;
               break;
            }
         }
         else if ( num == 0 )
         {	// 서버와 연결이 끊어짐
            printf("CLIENTB:disconnected by server\n");
            result = 4;
            return result;
         }

         ticks_ack = time(NULL) + TIMEGAP;	// (KST)
         if ( ticks_ack >= (ticks_send + 30) )
         {
            printf("CLIENTB:no response from server\n");
            result = 3;
            break;
         }
      }
   }

   return result;
}

int sendA_tdah_from_file(int sock_fd, char *file_name, char *fivhaf, char *scode)
{
   int      num, number_item, send_buf_len, tx_result = 0;
   char     send_buf[20480];
   char     length[5] = {0};
   char     numbers[3];

   FILE     *fp = NULL;
   char     temp[64] = {0};
   char     datetime[10] = {0};
   int      i, j;
   char     *lines;

   TX_HEADER   *txmsg = (TX_HEADER *) send_buf;
   ITEM_TYPE   *item_tdah;

   memset(send_buf, 0, sizeof(send_buf));
   fp = fopen(file_name, "r");
   if ( fp == NULL )
   {
      printf("CLIENTA:read %s error\n", file_name);
      return -1;
   }

   lines = fgets(temp, 64, fp);
   if (lines == NULL)
   {
      printf("CLIENTA:1'st line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }

   lines = fgets(temp, 64, fp);
   if (lines == NULL)
   {
      printf("CLIENTA:2'nd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(datetime, temp, 10);

   i = 0;
   while (!feof(fp))
   {
      lines = fgets(temp, 64, fp);
      if (lines != NULL)
      {
         char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
         char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

         item_tdah = (ITEM_TYPE *) &txmsg->dat[sizeof(ITEM_TYPE)*i];
         // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
         sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
         strncpy(item_tdah->sisul_code, temp1, 5);
         strncpy(item_tdah->measure_val, temp3, 6);
         item_tdah->item_code        = temp4[0];
         item_tdah->measure_status   = temp5[0];
         item_tdah->run_status       = temp6[0];
         item_tdah->pfacility_status = temp7[0];

         //printf("CLIENTA:tdah[%d]->sisul_cd = %c%c%c%c%c, Type = %c, Value = %c%c%c%c%c%c, Status = %c, Run Status = %c, 방지시설상태 = %c\n",
         //       i, item_tdah->sisul_code[0], item_tdah->sisul_code[1], item_tdah->sisul_code[2], item_tdah->sisul_code[3],
         //       item_tdah->sisul_code[4], item_tdah->item_code, item_tdah->measure_val[0], item_tdah->measure_val[1],
         //       item_tdah->measure_val[2], item_tdah->measure_val[3], item_tdah->measure_val[4], item_tdah->measure_val[5],
         //       item_tdah->measure_status, item_tdah->run_status, item_tdah->pfacility_status);
         i++;
      }
   }
   number_item = i;
   printf("CLIENTA:item numbers = %d\n", number_item);
   fclose(fp);
	
   if(number_item > 0)
   {
      strncpy(txmsg->command, "TDAH", 4);
      strncpy(txmsg->com_code, tempCom, 7);
      strncpy(txmsg->smoke_stack, scode, 3);
      send_buf_len = sizeof(TX_HEADER) - 1 + (number_item * sizeof(ITEM_TYPE)) + 2;

      if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
      else                       sprintf(length, "%4d", send_buf_len);
      strncpy(txmsg->total_len, length, 4);

      strncpy(txmsg->fiv_haf, fivhaf, 3);
      strncpy(txmsg->measure_time, datetime, 10);

      if(number_item > 99)       to_base36(number_item, numbers, 2);
      else                       sprintf(numbers, "%2d", number_item);
      strncpy(txmsg->num_item, numbers, 2);

      tx_result = send_check_ACKA(sock_fd, send_buf, send_buf_len);
      // 1'st & 2'nd 송수신 결과 처리 ============================
      fp = fopen(file_name, "r+");
      if ( fp != NULL )
      {
         fseek(fp, 0, SEEK_SET);
         if( tx_result >= 1 && tx_result <= 4 )
         {  // ACK수신, NACK수신, 응답없음, 서버와연결종료
            i = '0' + tx_result;
            fwrite(&i, sizeof(char), 1, fp);
         }
         else
         {
            fwrite("5", sizeof(char), 1, fp);
         }
         fclose(fp);
      }
   }

   return tx_result;
}

int sendA_tnoh_from_file(int sock_fd, char *file_name, char *scode)
{
   int      num, number_item, send_buf_len, tx_result= 0;
   char     send_buf[20480];
   char     length[5];
   char     numbers[3];
   FILE     *fp = NULL;
   char     temp[64] = {0};
   char     datetime[10] = {0};
   int      i, j;
   char     *lines;

   TX_HEADER   *txmsg = (TX_HEADER *) send_buf;
   ITEM_TNOH   *item_tnoh;

   memset(send_buf, 0, sizeof(send_buf));
   fp = fopen(file_name, "r");
   if ( fp == NULL )
   {
      printf("CLIENTA:read %s error\n", file_name);
      return -1;
   }

   lines = fgets(temp, 64, fp);
   if (lines == NULL)
   {
      printf("CLIENTA:1'st line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }

   lines = fgets(temp, 64, fp);
   if (lines == NULL)
   {
      printf("CLIENTA:2'nd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(datetime, temp, 10);
	
   i = 0;
   while (!feof(fp))
   {
      lines = fgets(temp, 64, fp);
      if (lines != NULL)
      {
         char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0}, temp4[10] = {0};
      
         item_tnoh = (ITEM_TNOH *) &txmsg->dat[sizeof(ITEM_TNOH)*i];
         // 시설코드, 측정항목, 가동상태, 방지시설정상여부
         sscanf(temp, "%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4); 

         if((temp3[0] >= '1' && temp3[0] <= '5') || temp4[0] != '1')
         {
            strncpy(item_tnoh->sisul_code, temp1, 5);
            item_tnoh->item_code        = temp2[0];
            item_tnoh->run_status       = temp3[0];
            item_tnoh->pfacility_status = temp4[0];

            //printf("CLIENTA:tnoh[%d]->Ssisul_cd = %c%c%c%c%c, Type = %c, Run Status = %c, .방지시설상태 = %c\n", i,
            //item_tnoh->sisul_code[0], item_tnoh->sisul_code[1], item_tnoh->sisul_code[2], item_tnoh->sisul_code[3], item_tnoh->sisul_code[4],
            //item_tnoh->item_code, item_tnoh->run_status, item_tnoh->pfacility_status);
            i++;
         }
      }
	}
   number_item = i;
   printf("CLIENTA:item numbers = %d\n", number_item);
   fclose(fp);
	
   if(number_item > 0)
   {
      strncpy(txmsg->command, "TNOH", 4);
      strncpy(txmsg->com_code, tempCom, 7);
      strncpy(txmsg->smoke_stack, scode, 3);
      send_buf_len = sizeof(TX_HEADER) - 1 + (number_item * sizeof(ITEM_TNOH)) + 2;

      if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
      else                       sprintf(length, "%4d", send_buf_len);
      strncpy(txmsg->total_len, length, 4);

      strncpy(txmsg->fiv_haf, "HAF", 3);
      strncpy(txmsg->measure_time, datetime, 10);

      if(number_item > 99)       to_base36(number_item, numbers, 2);
      else                       sprintf(numbers, "%2d", number_item);
      strncpy(txmsg->num_item, numbers, 2);

      tx_result = send_check_ACKA(sock_fd, send_buf, send_buf_len);
      // 1'st & 2'nd 송수신 결과 처리 ============================
      fp = fopen(file_name, "r+");
      if ( fp != NULL )
      {
         fseek(fp, 0, SEEK_SET);
         if( tx_result >= 1 && tx_result <= 4 )
         {  // ACK수신, NACK수신, 응답없음, 서버와연결종료
            i = '0' + tx_result;
            fwrite(&i, sizeof(char), 1, fp);
         }
         else
         {
            fwrite("5", sizeof(char), 1, fp);
         }
         fclose(fp);
      }
   }

   return tx_result;
}

int sendB_tnoh_from_file(int sock_fd, char *file_name, char *scode)
{
   int      num, number_item, send_buf_len, tx_result = 0;
   char     send_buf[20480];
   char     length[5];
   char     numbers[3];
   FILE     *fp = NULL;
   char     temp[64] = {0};
   char     datetime[10] = {0};
   int      i, j;
   char     *lines;

   TX_HEADER   *txmsg = (TX_HEADER *) send_buf;
   ITEM_TNOH   *item_tnoh;

   memset(send_buf, 0, sizeof(send_buf));
   fp = fopen(file_name, "r");
   if ( fp == NULL )
   {
      printf("CLIENTB:read %s error\n", file_name);
      return -1;
   }

   lines = fgets(temp, 64, fp);
   if (lines == NULL)
   {
      printf("CLIENTB:1'st line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   if ( temp[0] == '1' || temp[0] == '2' )
   {  // ACK/NAK수신 : 자동전송 대상이 아님
      fclose(fp);
      return 0;
   }

   lines = fgets(temp, 64, fp);
   if (lines == NULL)
   {
      printf("CLIENTB:2'nd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(datetime, temp, 10);
	
   i = 0;
   while (!feof(fp))
   {
      lines = fgets(temp, 64, fp);
      if (lines != NULL)
      {
         char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0}, temp4[10] = {0};
      
         item_tnoh = (ITEM_TNOH *) &txmsg->dat[sizeof(ITEM_TNOH)*i];
         // 시설코드, 측정항목, 가동상태, 방지시설정상여부
         sscanf(temp, "%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4); 

         if((temp3[0] >= '1' && temp3[0] <= '5') || temp4[0] != '1')
         {
            strncpy(item_tnoh->sisul_code, temp1, 5);
            item_tnoh->item_code        = temp2[0];
            item_tnoh->run_status       = temp3[0];
            item_tnoh->pfacility_status = temp4[0];

            //printf("CLIENTB:tnoh[%d]->Ssisul_cd = %c%c%c%c%c, Type = %c, Run Status = %c, .방지시설상태 = %c\n", i,
            //item_tnoh->sisul_code[0], item_tnoh->sisul_code[1], item_tnoh->sisul_code[2], item_tnoh->sisul_code[3], item_tnoh->sisul_code[4],
            //item_tnoh->item_code, item_tnoh->run_status, item_tnoh->pfacility_status);
            i++;
         }
      }
	}
   number_item = i;
   printf("CLIENTA:item numbers = %d\n", number_item);
   fclose(fp);
	
   if(number_item > 0)
   {
      strncpy(txmsg->command, "TNOH", 4);
      strncpy(txmsg->com_code, tempCom, 7);
      strncpy(txmsg->smoke_stack, scode, 3);
      send_buf_len = sizeof(TX_HEADER) - 1 + (number_item * sizeof(ITEM_TNOH)) + 2;

      if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
      else                       sprintf(length, "%4d", send_buf_len);
      strncpy(txmsg->total_len, length, 4);

      strncpy(txmsg->fiv_haf, "HAF", 3);
      strncpy(txmsg->measure_time, datetime, 10);

      if(number_item > 99)       to_base36(number_item, numbers, 2);
      else                       sprintf(numbers, "%2d", number_item);
      strncpy(txmsg->num_item, numbers, 2);

      tx_result = send_check_ACKB(sock_fd, send_buf, send_buf_len);
      // 1'st & 2'nd 송수신 결과 처리 ============================
      fp = fopen(file_name, "r+");
      if ( fp != NULL )
      {
         fseek(fp, 0, SEEK_SET);
         if( tx_result >= 1 && tx_result <= 4 )
         {  // ACK수신, NACK수신, 응답없음, 서버와연결종료
            i = '0' + tx_result;
            fwrite(&i, sizeof(char), 1, fp);
         }
         else
         {
            fwrite("5", sizeof(char), 1, fp);
         }
         fclose(fp);
      }
   }

   return tx_result;
	
}

int sendB_tfdh_from_file(int sock_fd, char *file_name, char *fivhaf, int flag, char *scode)
{
   int      num, number_item, send_buf_len, tx_result = 0;
   char     send_buf[20480];
   char     length[5];
   char     numbers[3];
   FILE     *fp = NULL;
   char     temp[64] = {0};
   char     datetime[10] = {0};
   int      i, j;
   char     *lines;

   TX_HEADER   *txmsg = (TX_HEADER *) send_buf;
   ITEM_TYPE   *item_tfdh;

   memset(send_buf, 0, sizeof(send_buf));
   fp = fopen(file_name, "r");
   if ( fp == NULL )
   {
      //printf("CLIENTB:read %s error\n", file_name);
      return -1;
   }

   lines = fgets(temp, 64, fp);
   if (lines == NULL)
   {
      printf("CLIENTB:1'st line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   if(flag == 0)
   {
      if ( temp[0] == '1' || temp[0] == '2' || (temp[0] >= 'A' && temp[0] <= 'F') )
      {  // ACK/NAK수신 또는 전원단절생성자료 : 자동전송 대상이 아님
         fclose(fp);
         return 0;
      }
   }
   else
   {
      if ( temp[0] != '0')
      {  // ACK/NAK수신 또는 전원단절생성자료 : 자동전송 대상이 아님
         fclose(fp);
         return 0;
      }
   }

   lines = fgets(temp, 64, fp);
   if (lines == NULL)
   {
      printf("CLIENTB:2'nd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(datetime, temp, 10);

   i = 0;
   while (!feof(fp))
   {
      lines = fgets(temp, 64, fp);
      if (lines != NULL)
      {
         char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
         char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

         item_tfdh = (ITEM_TYPE *) &txmsg->dat[sizeof(ITEM_TYPE)*i];
         // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
         sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
         strncpy(item_tfdh->sisul_code, temp1, 5);
         strncpy(item_tfdh->measure_val, temp3, 6);
         item_tfdh->item_code        = temp4[0];
         item_tfdh->measure_status   = temp5[0];
         item_tfdh->run_status       = temp6[0];
         item_tfdh->pfacility_status = temp7[0];

         //printf("CLIENTB:tfdh[%d]->sisul_cd = %c%c%c%c%c, Type = %c, Value = %c%c%c%c%c%c, Status = %c, Run Status = %c, 방지시설상태 = %c\n",
         //       i, item_tfdh->sisul_code[0], item_tfdh->sisul_code[1], item_tfdh->sisul_code[2], item_tfdh->sisul_code[3],
         //       item_tfdh->sisul_code[4], item_tfdh->item_code, item_tfdh->measure_val[0], item_tfdh->measure_val[1],
         //       item_tfdh->measure_val[2], item_tfdh->measure_val[3], item_tfdh->measure_val[4], item_tfdh->measure_val[5],
         //       item_tfdh->measure_status, item_tfdh->run_status, item_tfdh->pfacility_status);
         i++;
      }
   }
   number_item = i;
   printf("CLIENTB:item numbers = %d\n", number_item);
   fclose(fp);
	
   if(number_item > 0)
   {
      strncpy(txmsg->command, "TFDH", 4);
      strncpy(txmsg->com_code, tempCom, 7);
      strncpy(txmsg->smoke_stack, scode, 3);
      send_buf_len = sizeof(TX_HEADER) - 1 + (number_item * sizeof(ITEM_TYPE)) + 2;

      if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
      else                       sprintf(length, "%4d", send_buf_len);
      strncpy(txmsg->total_len, length, 4);

      strncpy(txmsg->fiv_haf, fivhaf, 3);
      strncpy(txmsg->measure_time, datetime, 10);

      if(number_item > 99)       to_base36(number_item, numbers, 2);
      else                       sprintf(numbers, "%2d", number_item);
      strncpy(txmsg->num_item, numbers, 2);

      tx_result = send_check_ACKB(sock_fd, send_buf, send_buf_len);
      // 1'st & 2'nd 송수신 결과 처리 ============================
      fp = fopen(file_name, "r+");
      if ( fp != NULL )
      {
         fseek(fp, 0, SEEK_SET);
         if( tx_result >= 1 && tx_result <= 4 )
         {  // ACK수신, NACK수신, 응답없음, 서버와연결종료
            i = '0' + tx_result;
            fwrite(&i, sizeof(char), 1, fp);
         }
         else
         {
            fwrite("5", sizeof(char), 1, fp);
         }
         fclose(fp);
      }
   }

   return tx_result;
}

int sendA_tddh_from_file(int sock_fd, char *file_name, char *fivhaf, char *scode)
{
   int      num, number_item, send_buf_len, tx_result = 0;
   char     send_buf[20480];
   char     length[5];
   char     numbers[3];
   FILE     *fp = NULL;
   char     temp[64] = {0};
   char     yyyymmdd[8] = {0};
   char     count[3] = {0};
   char     ctdah[3] = {0};
   char     ctofh[3] = {0};
   char     citem[3] = {0};
   int      i, j;
   char     *lines;

   DAILY_CMMD  *txmsg = (DAILY_CMMD *) send_buf;
   DAILY_ITEM  *item_tddh;

   memset(send_buf, 0, sizeof(send_buf));
   fp = fopen(file_name, "r");
   if ( fp == NULL )
   {
      //printf("CLIENTA:read %s error\n", file_name);
      return -1;
   }

   lines = fgets(temp, 64, fp);  // 생성코드
   if (lines == NULL)
   {
      printf("CLIENTA:1'st line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }

   lines = fgets(temp, 64, fp);  // YYYYMMDD(마감기준일)
   if (lines == NULL)
   {
      printf("CLIENTA:2'nd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(yyyymmdd, temp, 8);
	
   lines = fgets(temp, 64, fp);  // 일자료건수
   if (lines == NULL)
   {
      printf("CLIENTA:3'rd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(count, temp, 3);
	
   lines = fgets(temp, 64, fp);  // TDAH건수
   if (lines == NULL)
   {
      printf("CLIENTA:4'th line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(ctdah, temp, 3);
	
   lines = fgets(temp, 64, fp);  // TOFH건수
   if (lines == NULL)
   {
      printf("CLIENTA:5'th line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(ctofh, temp, 3);
	
   lines = fgets(temp, 64, fp);  // 항목수
   if (lines == NULL)
   {
      printf("CLIENTA:6'th line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(citem, temp, 2);

   i = 0;
   while (!feof(fp))
   {
      lines = fgets(temp, 64, fp);
      if (lines != NULL)
      {
         char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
         char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

         item_tddh = (DAILY_ITEM *) &send_buf[sizeof(DAILY_CMMD)+sizeof(DAILY_ITEM)*i];
         // 시설코드, 측정항목, 정상건수, 비정상건수, 통신불량건수, 전원단절건수, 점검중건수
         sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
         strncpy(item_tddh->Fcode, temp1, 5);
         item_tddh->Icode = temp2[0];
         strncpy(item_tddh->normal,  temp3, 3);
         strncpy(item_tddh->abnorm,  temp4, 3);
         strncpy(item_tddh->commerr, temp5, 3);
         strncpy(item_tddh->pwrfail, temp6, 3);
         strncpy(item_tddh->check,   temp7, 3);

         //printf("CLIENTA:tddh[%d]->Fcode = %c%c%c%c%c, Icode = %c, normal = %c%c%c, abnorm = %c%c%c, commerr = %c%c%c, pwrfail = %c%c%c, check = %c%c%c\n",
         //i, item_tddh->Fcode[0], item_tddh->Fcode[1], item_tddh->Fcode[2], item_tddh->Fcode[3], item_tddh->Fcode[4], item_tddh->Icode,
         //item_tddh->normal[0], item_tddh->normal[1], item_tddh->normal[2], item_tddh->abnorm[0], item_tddh->abnorm[1], item_tddh->abnorm[2],
         //item_tddh->commerr[0], item_tddh->commerr[1], item_tddh->commerr[2], item_tddh->pwrfail[0], item_tddh->pwrfail[1], item_tddh->pwrfail[2],
         //item_tddh->check[0], item_tddh->check[1], item_tddh->check[2]);
         i++;
      }
   }
   number_item = i;
   printf("CLIENTA:item numbers = %d\n", number_item);
   fclose(fp);

   if(number_item > 0)
   {
      strncpy(txmsg->command, "TDDH", 4);
      strncpy(txmsg->com_code, tempCom, 7);
      strncpy(txmsg->smoke_stack, scode, 3);
      send_buf_len = sizeof(DAILY_CMMD) + (number_item * sizeof(DAILY_ITEM)) + 2;

      if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
      else                       sprintf(length, "%4d", send_buf_len);
      strncpy(txmsg->total_len, length, 4);

      strncpy(txmsg->fiv_haf, fivhaf, 3);
   	strncpy(txmsg->date, yyyymmdd, 8);
   	strncpy(txmsg->num_daily, count, 3);
   	strncpy(txmsg->num_tdah, ctdah, 3);
   	strncpy(txmsg->num_tofh, ctofh, 3);
      if(number_item > 99)       to_base36(number_item, citem, 2);
      else                       sprintf(citem, "%2d", number_item);
   	strncpy(txmsg->num_item, citem, 2);

      tx_result = send_check_ACKA(sock_fd, send_buf, send_buf_len);
      // 1'st & 2'nd 송수신 결과 처리 ============================
      fp = fopen(file_name, "r+");
      if ( fp != NULL )
      {
         fseek(fp, 0, SEEK_SET);
         if( tx_result >= 1 && tx_result <= 4 )
         {  // ACK수신, NACK수신, 응답없음, 서버와연결종료
            i = '0' + tx_result;
            fwrite(&i, sizeof(char), 1, fp);
         }
         else
         {
            fwrite("5", sizeof(char), 1, fp);
         }
         fclose(fp);
      }
   }

   return tx_result;
}

int sendB_tddh_from_file(int sock_fd, char *file_name, char *fivhaf, char *scode)
{
	int      num, number_item, send_buf_len, tx_result = 0;
	char     send_buf[20480];
	char     length[5];
	char     numbers[3];
	FILE     *fp = NULL;
	char     temp[64] = {0};
	char     yyyymmdd[8] = {0};
	char     count[3] = {0};
	char     ctdah[3] = {0};
	char     ctofh[3] = {0};
	char     citem[3] = {0};
	int      i, j;
	char     *lines;

   DAILY_CMMD  *txmsg = (DAILY_CMMD *) send_buf;
   DAILY_ITEM  *item_tddh;

   memset(send_buf, 0, sizeof(send_buf));
   fp = fopen(file_name, "r");
   if ( fp == NULL )
   {
      //printf("CLIENTB:read %s error\n", file_name);
      return -1;
   }

   lines = fgets(temp, 64, fp);  // 생성코드
   if (lines == NULL)
   {
      printf("CLIENTB:1'st line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   if ( temp[0] == '1' || temp[0] == '2' )
   {  // ACK/NAK수신 : 자동전송 대상이 아님
      fclose(fp);
      return 0;
   }

   lines = fgets(temp, 64, fp);  // YYYYMMDD(마감기준일)
   if (lines == NULL)
   {
      printf("CLIENTB:2'nd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(yyyymmdd, temp, 8);
	
   lines = fgets(temp, 64, fp);  // 일자료건수
   if (lines == NULL)
   {
      printf("CLIENTB:3'rd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(count, temp, 3);
	
   lines = fgets(temp, 64, fp);  // TDAH건수
   if (lines == NULL)
   {
      printf("CLIENTB:4'th line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(ctdah, temp, 3);
	
   lines = fgets(temp, 64, fp);  // TOFH건수
   if (lines == NULL)
   {
      printf("CLIENTA:5'th line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(ctofh, temp, 3);
	
   lines = fgets(temp, 64, fp);  // 항목수
   if (lines == NULL)
   {
      printf("CLIENTA:6'th line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(citem, temp, 2);
	
   i = 0;
   while (!feof(fp))
   {
      lines = fgets(temp, 64, fp);
      if (lines != NULL)
      {
         char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
         char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

         item_tddh = (DAILY_ITEM *) &send_buf[sizeof(DAILY_CMMD)+sizeof(DAILY_ITEM)*i];
         // 시설코드, 측정항목, 정상건수, 비정상건수, 통신불량건수, 전원단절건수, 점검중건수
         sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
         strncpy(item_tddh->Fcode, temp1, 5);
         item_tddh->Icode = temp2[0];
         strncpy(item_tddh->normal,  temp3, 3);
         strncpy(item_tddh->abnorm,  temp4, 3);
         strncpy(item_tddh->commerr, temp5, 3);
         strncpy(item_tddh->pwrfail, temp6, 3);
         strncpy(item_tddh->check,   temp7, 3);

         printf("CLIENTB:tddh[%d]->Fcode = %c%c%c%c%c, Icode = %c, normal = %c%c%c, abnorm = %c%c%c, commerr = %c%c%c, pwrfail = %c%c%c, check = %c%c%c\n",
         i, item_tddh->Fcode[0], item_tddh->Fcode[1], item_tddh->Fcode[2], item_tddh->Fcode[3], item_tddh->Fcode[4], item_tddh->Icode,
         item_tddh->normal[0], item_tddh->normal[1], item_tddh->normal[2], item_tddh->abnorm[0], item_tddh->abnorm[1], item_tddh->abnorm[2],
         item_tddh->commerr[0], item_tddh->commerr[1], item_tddh->commerr[2], item_tddh->pwrfail[0], item_tddh->pwrfail[1], item_tddh->pwrfail[2],
         item_tddh->check[0], item_tddh->check[1], item_tddh->check[2]);
         i++;
      }
   }
   number_item = i;
   printf("CLIENTB:item numbers = %d\n", number_item);
   fclose(fp);

   if(number_item > 0)
   {
      strncpy(txmsg->command, "TDDH", 4);
      strncpy(txmsg->com_code, tempCom, 7);
      strncpy(txmsg->smoke_stack, scode, 3);
      send_buf_len = sizeof(DAILY_CMMD) + (number_item * sizeof(DAILY_ITEM)) + 2;

      if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
      else                       sprintf(length, "%4d", send_buf_len);
      strncpy(txmsg->total_len, length, 4);

      strncpy(txmsg->fiv_haf, fivhaf, 3);
   	strncpy(txmsg->date, yyyymmdd, 8);
   	strncpy(txmsg->num_daily, count, 3);
   	strncpy(txmsg->num_tdah, ctdah, 3);
   	strncpy(txmsg->num_tofh, ctofh, 3);
      if(number_item > 99)       to_base36(number_item, citem, 2);
      else                       sprintf(citem, "%2d", number_item);
   	strncpy(txmsg->num_item, citem, 2);

      tx_result = send_check_ACKB(sock_fd, send_buf, send_buf_len);
      // 1'st & 2'nd 송수신 결과 처리 ============================
      fp = fopen(file_name, "r+");
      if ( fp != NULL )
      {
         fseek(fp, 0, SEEK_SET);
         if( tx_result >= 1 && tx_result <= 4 )
         {  // ACK수신, NACK수신, 응답없음, 서버와연결종료
            i = '0' + tx_result;
            fwrite(&i, sizeof(char), 1, fp);
         }
         else
         {
            fwrite("5", sizeof(char), 1, fp);
         }
         fclose(fp);
      }
   }

   return tx_result;
}

int sendA_tofh_from_file(int sock_fd, char *file_name, char *fivhaf, char *scode)
{
   int      num, number_item, send_buf_len, tx_result = 0;
   char     send_buf[20480];
   char     length[5];
   char     numbers[3];
   FILE     *fp = NULL;
   char     temp[64] = {0};
   char     yyyymmdd[8] = {0};
   char     count[3] = {0};
   int      i, j;
   char     *lines;
   time_t   ticks_date, ticks_cur;
   struct tm time_eval;

   TOFH_TYPE   *txmsg = (TOFH_TYPE *) send_buf;

   memset(send_buf, 0, sizeof(send_buf));
   fp = fopen(file_name, "r");
   if ( fp == NULL )
   {
      printf("CLIENTA:read %s error\n", file_name);
      return -1;
   }

   lines = fgets(temp, 64, fp);  // 생성코드
   if (lines == NULL)
   {
      printf("CLIENTA:1'st line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }

   lines = fgets(temp, 64, fp);  // 전원단절 기준일자
   if (lines == NULL)
   {
      printf("CLIENTA:2'nd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(yyyymmdd, temp, 8);

   lines = fgets(temp, 64, fp);  // 전원단절 건수
   if (lines == NULL)
   {
      printf("CLIENTA:3'rd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(count, temp, 3);
	
   i = 0;
   while (!feof(fp))
   {
      lines = fgets(temp, 64, fp);
      if (lines != NULL)
      {
         if ( strncmp(temp, "HHMM", 4) != 0 )
         {
            strncpy(txmsg->time[i++], temp, 4);    // 시분4자리
         }
      }
   }

   number_item = i;
   printf("CLIENTA:number_item = %d\n", number_item);
   fclose(fp);

   if(number_item > 0)
   {
      strncpy(txmsg->command, "TOFH", 4);
      strncpy(txmsg->com_code, tempCom, 7);
      strncpy(txmsg->smoke_stack, scode, 3);
      send_buf_len = 4 + 7 + 3 + 4 + 3 + 8 + 3 + (number_item * 4) + 2;

      if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
      else                       sprintf(length, "%4d", send_buf_len);
      strncpy(txmsg->total_len, length, 4);
      
      strncpy(txmsg->fiv_haf, fivhaf, 3);
      strncpy(txmsg->date, yyyymmdd, 8);
      sprintf(temp, "%3d", number_item);
      strncpy(count, temp, 3);
      strncpy(txmsg->num_time, count, 3);

      tx_result = send_check_ACKA(sock_fd, send_buf, send_buf_len);
      // 1'st & 2'nd 송수신 결과 처리 ============================
      fp = fopen(file_name, "r+");
      if ( fp != NULL )
      {
         fseek(fp, 0, SEEK_SET);
         if( tx_result >= 1 && tx_result <= 4 )
         {  // ACK수신, NACK수신, 응답없음, 서버와연결종료
            i = '0' + tx_result;
            fwrite(&i, sizeof(char), 1, fp);
         }
         else
         {
            fwrite("5", sizeof(char), 1, fp);
         }
         fclose(fp);
      }
   }

   return tx_result;
}

int sendB_tofh_from_file(int sock_fd, char *file_name, char *fivhaf, char *scode, struct tm *lt)
{
   int      num, number_item, send_buf_len, tx_result = 0;
   char     send_buf[20480];
   char     length[5];
   char     numbers[3];
   FILE     *fp = NULL;
   char     temp[64] = {0};
   char     yyyymmdd[8] = {0};
   char     count[3] = {0};
   int      i, j;
   char     *lines;
   time_t   ticks_date, ticks_cur;
   struct tm time_eval;

   TOFH_TYPE   *txmsg = (TOFH_TYPE *) send_buf;

   memset(send_buf, 0, sizeof(send_buf));
   fp = fopen(file_name, "r");
   if ( fp == NULL )
   {
      printf("CLIENTB:read %s error\n", file_name);
      return -1;
   }

   lines = fgets(temp, 64, fp);  // 생성코드
   if (lines == NULL)
   {
      printf("CLIENTB:1'st line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   if ( temp[0] == '1' || temp[0] == '2' )
   {  // ACK/NAK수신 : 자동전송 대상이 아님
      fclose(fp);
      return 0;
   }

   lines = fgets(temp, 64, fp);  // 전원단절 기준일자
   if (lines == NULL)
   {
      printf("CLIENTB:2'nd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(yyyymmdd, temp, 8);

   lines = fgets(temp, 64, fp);  // 전원단절 건수
   if (lines == NULL)
   {
      printf("CLIENTB:3'rd line of %s = NULL\n", file_name);
      fclose(fp);
      return -1;
   }
   strncpy(count, temp, 3);
	
   i = 0;
   #if 1
   if(TickCFlag == 1)
   {
      #if 1
      sprintf(temp, "%c%c%c%c-%c%c-%c%c 00:00:00", yyyymmdd[0], yyyymmdd[1], yyyymmdd[2], yyyymmdd[3], yyyymmdd[4], yyyymmdd[5], yyyymmdd[6], yyyymmdd[7]);
      memset(&time_eval, 0, sizeof(time_eval));
      strptime(temp, "%Y-%m-%d %H:%M:%S", &time_eval);
      ticks_date = mktime(&time_eval)+32400; // (KST)
      //ticks_date = (ticks_cur+32400) - ((ticks_cur+32400) % 86400);
      #else
      ticks_date = (Ticks_Cur+32400) - ((Ticks_Cur+32400) % 86400);
      #endif
      printf("JONATHAN:Start=%ld, End=%ld -> Cur=%ld\n", Ticks_Cur, Ticks_New, ticks_date);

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
               if(ticks_cur >= (Ticks_Cur+32400) && ticks_cur < (Ticks_New+32400))
               {
                  strncpy(txmsg->time[i++], temp, 4);    // 시분4자리
               }
            }
         }
      }
   }
   else
   #endif
   {
      while (!feof(fp))
      {
         lines = fgets(temp, 64, fp);
         if (lines != NULL)
         {
            if ( strncmp(temp, "HHMM", 4) != 0 )
            {
               strncpy(txmsg->time[i++], temp, 4);    // 시분4자리
            }
         }
      }
   }

   number_item = i;
   printf("CLIENTB:number_item = %d\n", number_item);
   fclose(fp);

   if(number_item > 0)
   {
      strncpy(txmsg->command, "TOFH", 4);
      strncpy(txmsg->com_code, tempCom, 7);
      strncpy(txmsg->smoke_stack, scode, 3);
      send_buf_len = 4 + 7 + 3 + 4 + 3 + 8 + 3 + (number_item * 4) + 2;

      if(send_buf_len > 9999)    to_base36(send_buf_len, length, 4);
      else                       sprintf(length, "%4d", send_buf_len);
      strncpy(txmsg->total_len, length, 4);
      
      strncpy(txmsg->fiv_haf, fivhaf, 3);
      strncpy(txmsg->date, yyyymmdd, 8);
      sprintf(temp, "%3d", number_item);
      strncpy(count, temp, 3);
      strncpy(txmsg->num_time, count, 3);

      tx_result = send_check_ACKB(sock_fd, send_buf, send_buf_len);
      // 1'st & 2'nd 송수신 결과 처리 ============================
      fp = fopen(file_name, "r+");
      if ( fp != NULL )
      {
         fseek(fp, 0, SEEK_SET);
         if( tx_result >= 1 && tx_result <= 4 )
         {  // ACK수신, NACK수신, 응답없음, 서버와연결종료
            i = '0' + tx_result;
            fwrite(&i, sizeof(char), 1, fp);
         }
         else
         {
            fwrite("5", sizeof(char), 1, fp);
         }
         fclose(fp);
      }
   }
   return tx_result;
}

int sendA_ttim_recv_ptim(int sock_fd)
{
   int      num, send_buf_len, tx_result;
   char     send_buf[1024];
   char     read_buf[128];
   char     length[5];
   char     temp[64] = {0};
   int      i;
   uint16_t crc;
   time_t   ticks_send, ticks_ack;

   TTIM_TYPE   *txmsg = (TTIM_TYPE *) send_buf;

   memset(send_buf, 0, sizeof(send_buf));
	strncpy(txmsg->command, "TTIM", 4);
	strncpy(txmsg->com_code, tempCom, 7);
	strncpy(txmsg->smoke_stack, tempSmoke[0], 3);
   send_buf_len = sizeof(TTIM_TYPE) + 2;
   sprintf(length, "%4d", send_buf_len);
   strncpy(txmsg->total_len, length, 4);
					
   crc = crc16(send_buf, send_buf_len - 2);
   send_buf[send_buf_len-2] = (char)(crc >> 8);
   send_buf[send_buf_len-1] = (char)(crc & 0xff);
	
	printf("CLIENTA:send_buf = ");
   for ( i = 0; i < (send_buf_len - 2); i++ )
   {
      if(send_buf[i] < 0x80)  printf("%c", send_buf[i]);
      else                    printf("0x%2X ", send_buf[i]);
   }
	printf("0x%02X,", send_buf[send_buf_len - 2]);
	printf("0x%02X", send_buf[send_buf_len - 1]);
	printf("\n");
  
   // 30초 동안 PTIM을 기다림 시작 ====================
   tx_result = 0;

   for(i = 0;  i < 2;  i++)
   {
      write(sock_fd, send_buf, send_buf_len);
      printf("CLIENTA:send to server & wait PTIM\n");

      ticks_send = time(NULL) + TIMEGAP;	// (KST)
      while (1)
      {  // 30초 동안 PTIM을 기다림
         num = recv(sock_fd, read_buf, sizeof(read_buf), MSG_DONTWAIT);
         //printf("CLIENTA:num = %d\n", num);
         if ( num == 0 )
         {  // 서버와 연결이 끊어짐
            printf("CLIENTA:disconnected by server\n");
            tx_result = 4;
            return tx_result;
         }
         else if(num == 1)
         {	// 서버로 부터 수신함
            if ( read_buf[0] == 0x15 )
            {
               printf("CLIENTA:received NAK\n");
               tx_result = 2;
            }
         }
         else if ( num == 32 )
         {  // 서버로 부터 수신함
            crc = crc16(read_buf, 30);
            if ( read_buf[30] == (char)(crc >> 8) && read_buf[31] == (char)(crc & 0xff) )
            {
               if ( strncmp(read_buf, "PTIM", 4) == 0 )
               {
                  printf("CLIENTA:received PTIM\n");
                  memset(&recvA_ptim, 0, sizeof(recvA_ptim));
                  strncpy((char *)&recvA_ptim, read_buf, sizeof(recvA_ptim));
                  tx_result = 1;
                  return tx_result;
               }
            }
         }

         ticks_ack = time(NULL) + TIMEGAP;	// (KST)
         if ( ticks_ack >= (ticks_send + 30) )
         {
            printf("CLIENTA:no response from server\n");
            tx_result = 3;
            break;
         }
   	}
   	// 30초 동안 PTIM을 기다림 끝 ======================
   }
   return tx_result;
}

void Check_TofhFIV(int month, int day, int idx)
{
   int      k, diff_flag;
   char     filename[64] = {0};
   char     temp[64] = {0};

   FILE     *fp = NULL;
   TOFH_FIV *tofh;

   diff_flag = 0;
   tofh = &tofhFIV[idx][month - 1][day - 1];
   //printf("MAIN:Check tofhFIV : Year = %s, Count = %d\n", tofh->Year, tofh->Count);
   sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[idx], month, day);      // filename ==> "/tofhF/01/01/tofhF.txt"
   fp = fopen(filename, "r");
   if ( fp != NULL )
   {
      fgets(temp, 64, fp);     // Process
      tofh->Process = temp[0];

      fgets(temp, 64, fp);     // Year
      if(strncmp(temp, "        ", 8) != 0 && strncmp(tofh->Year, "        ", 8) == 0)
         strncpy(tofh->Year, temp, 8);

      fgets(temp, 64, fp);     // Count
      for ( k = 0; k < 288; k++ )
      {
         fgets(temp, 64, fp);  // HHMM
         if(strncmp(temp, tofh->Data[k].Time, 4) != 0)
         {
            diff_flag = 1;
            if(tofh->Count > 0)  tofh->Count--;
         }
      }
      fclose(fp);
   }

   if(diff_flag == 0)
      return;

   //printf("MAIN:Saving tofhFIV : Year = %s, Count = %d\n", tofh->Year, tofh->Count);
   sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[idx], month, day);      // filename ==> "/tofhF/01/01/tofhF.txt"
   fp = fopen(filename, "w");
   if ( fp != NULL )
   {
      if(tofh->Count > 0)
      {
         sprintf(temp, "%c\n%s\n%3d\n", tofh->Process, tofh->Year, tofh->Count);
         fputs(temp, fp);
         for ( k = 0; k < 288; k++ )
         {
            sprintf(temp, "%s\n", &tofh->Data[k].Time);
            fputs(temp, fp);
         }
         fclose(fp);
      }
      else
      {
         fclose(fp);
         sprintf(temp, "rm %s", filename);
         system(temp);
      }
   }
}

void Check_TofhHAF(int month, int day, int idx)
{
   int      k, diff_flag;
   char     filename[64] = {0};
   char     temp[64] = {0};

   FILE     *fp = NULL;
   TOFH_HAF *tofh;

   diff_flag = 0;
   tofh = &tofhHAF[idx][month - 1][day - 1];
   //printf("MAIN:Check tofhHAF : Year = %s, Count = %d\n", tofh->Year, tofh->Count);
   sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[idx], month, day);      // filename ==> "/tofhH/01/01/tofhH.txt"
   fp = fopen(filename, "r");
   if ( fp != NULL )
   {
      fgets(temp, 64, fp);     // Process
      tofh->Process = temp[0];

      fgets(temp, 64, fp);     // Year
      if(strncmp(temp, "        ", 8) != 0 && strncmp(tofh->Year, "        ", 8) == 0)
         strncpy(tofh->Year, temp, 8);

      fgets(temp, 64, fp);     // Count
      for ( k = 0; k < 48; k++ )
      {
         fgets(temp, 64, fp);  // HHMM
         if(strncmp(temp, tofh->Data[k].Time, 4) != 0)
         {
            diff_flag = 1;
            if(tofh->Count > 0)  tofh->Count--;
         }
      }
      fclose(fp);
   }

   if(diff_flag == 0)
      return;

   //printf("MAIN:Saving tofhHAF : Year = %s, Count = %d\n", tofh->Year, tofh->Count);
   sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[idx], month, day);      // filename ==> "/tofhH/01/01/tofhH.txt"
   fp = fopen(filename, "w");
   if ( fp != NULL )
   {
      if(tofh->Count > 0)
      {
         sprintf(temp, "%c\n%s\n%3d\n", tofh->Process, tofh->Year, tofh->Count);
         fputs(temp, fp);
         for ( k = 0; k < 48; k++ )
         {
            sprintf(temp, "%s\n", &tofh->Data[k].Time);
            fputs(temp, fp);
         }
         fclose(fp);
      }
      else
      {
         fclose(fp);
         sprintf(temp, "rm %s", filename);
         system(temp);
      }
   }
}

void Check_SaveFIV(int month, int day, int ptr, int idx)
{
   int      k;
   char     filename[64] = {0};
   char     temp[64] = {0};

   FILE     *fp = NULL;

   for(k = ptr+1;  k < 288;  k++)
   {
      sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], month, day, k);    // filename ==> "/saveF/01/01/001.txt"
      fp = fopen(filename, "r");
      if ( fp != NULL )
      {
         fclose(fp);
         printf("SERVER:Delete Data5min : %s\n", filename);
         sprintf(temp, "rm %s\n", filename);
         system(temp);

         strcpy(tofhFIV[idx][month-1][day-1].Data[k].Time, "HHMM");
      }
   }
}

void Check_SaveHAF(int month, int day, int ptr, int idx)
{
   int      k;
   char     filename[64] = {0};
   char     temp[64] = {0};

   FILE     *fp = NULL;

   for(k = ptr+1;  k < 48;  k++)
   {
      sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], month, day, k);    // filename ==> "/saveH/01/01/001.txt"
      fp = fopen(filename, "r");
      if ( fp != NULL )
      {
         fclose(fp);
         printf("SERVER:Delete Data30min : %s\n", filename);
         sprintf(temp, "rm %s\n", filename);
         system(temp);

         strcpy(tofhHAF[idx][month-1][day-1].Data[k].Time, "HHMM");
      }
   }
}

void Check_Channel_Range(void)
{
   int   i, idx, ssidx;

   for(i = 0;  i < MAX_SS;  i++)
   {
      FirstCH[i] = 0;
      LastCH [i] = 0;
   }

   idx = 0;
   ssidx = 0;
   FirstCH[idx] = 0;
   LastCH [idx] = FirstCH[idx] + MAX_SUB_CH;
   while(1)
   {
      for(i = ssidx+1;  i < MAX_SS;  i++)
      {
         if(strncmp(SmokeStack[i], SmokeStack[ssidx], 6) != 0 && strncmp(SmokeStack[i], "\"null\"", 6) != 0)
         {
            idx++;
            ssidx = i;
            FirstCH[idx] = LastCH[idx - 1];
            LastCH [idx] = FirstCH[idx] + MAX_SUB_CH;
            break;
         }

         LastCH[idx] += MAX_SUB_CH;
      }

      if(LastCH[idx] >= MAX_CH)  break;
      if(ssidx >= MAX_SS)  break;
   }

   printf("First Ch = ");
   for(i = 0;  i < MAX_SS;  i++)    printf("%d ", FirstCH[i]);
   printf("\n");

   printf("Last Ch = ");
   for(i = 0;  i < MAX_SS;  i++)    printf("%d ", LastCH[i]);
   printf("\n");
}

void daily_processN(time_t ticks_daily)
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
   printf("DAILY:(RCVD):%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_daily->tm_year + 1900 - 2000, lt_daily->tm_mon + 1, lt_daily->tm_mday, lt_daily->tm_hour, lt_daily->tm_min, lt_daily->tm_sec);
   ticks_daily -= (24 * 60 * 60);
   lt_daily = localtime(&ticks_daily);
   cur_time.tm_year = lt_daily->tm_year;
   cur_time.tm_mon  = lt_daily->tm_mon;
   cur_time.tm_mday = lt_daily->tm_mday;
   cur_time.tm_hour = lt_daily->tm_hour;
   cur_time.tm_min  = lt_daily->tm_min;
   cur_time.tm_sec  = lt_daily->tm_sec;
   printf("DAILY:(BACK):%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_daily->tm_year + 1900 - 2000, lt_daily->tm_mon + 1, lt_daily->tm_mday, lt_daily->tm_hour, lt_daily->tm_min, lt_daily->tm_sec);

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
      printf("DAILY:daily_count = %d\n", daily_count);
						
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
               printf("DAILY:ch = %d, temp = %s", ch, temp);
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
void daily_process(time_t ticks_daily)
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
      daily_processN( ticks_daily );
      return;
   }

   lt_daily = localtime(&ticks_daily);
   printf("DAILY:(RCVD):%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_daily->tm_year + 1900 - 2000, lt_daily->tm_mon + 1, lt_daily->tm_mday, lt_daily->tm_hour, lt_daily->tm_min, lt_daily->tm_sec);
   ticks_daily -= (24 * 60 * 60);
   lt_daily = localtime(&ticks_daily);
   cur_time.tm_year = lt_daily->tm_year;
   cur_time.tm_mon  = lt_daily->tm_mon;
   cur_time.tm_mday = lt_daily->tm_mday;
   cur_time.tm_hour = lt_daily->tm_hour;
   cur_time.tm_min  = lt_daily->tm_min;
   cur_time.tm_sec  = lt_daily->tm_sec;
   printf("DAILY:(BACK):%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_daily->tm_year + 1900 - 2000, lt_daily->tm_mon + 1, lt_daily->tm_mday, lt_daily->tm_hour, lt_daily->tm_min, lt_daily->tm_sec);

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
      //   printf("DAILY:daily5min[%d].Fcode = %c%c%c%c%c, .Icode = %c\n", ch, daily5min[ch].Fcode[0], daily5min[ch].Fcode[1], 
      //          daily5min[ch].Fcode[2], daily5min[ch].Fcode[3], daily5min[ch].Fcode[4], daily5min[ch].Icode);
      //}
      //printf("DAILY:daily_total = %d, daily_tdah = %d, daily_tofh = %d\n", daily_total, daily_tdah, daily_tofh);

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
      //   printf("DAILY:count[%d][0] = %d, count[%d][1] = %d, count[%d][2] = %d, count[%d][3] = %d, count[%d][4] = %d, total[%d] = %d\n",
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
      printf("DAILY:daily_count = %d\n", daily_count);
						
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
      //   printf("DAILY:daily30min[%d].Fcode = %c%c%c%c%c, .Icode = %c\n", ch, daily30min[ch].Fcode[0], daily30min[ch].Fcode[1], daily30min[ch].Fcode[2],
      //          daily30min[ch].Fcode[3], daily30min[ch].Fcode[4], daily30min[ch].Icode);
      //}
      //printf("DAILY:daily_total = %d, daily_tdah = %d, daily_tofh = %d\n", daily_total, daily_tdah, daily_tofh);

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
      //   printf("DAILY:count[%d][0] = %d, count[%d][1] = %d, count[%d][2] = %d, count[%d][3] = %d, count[%d][4] = %d, total[%d] = %d\n",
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

int CheckB_Data_File(char *filename)
{
   FILE  *fp = NULL;
   char  *lines;
   char  temp[64] = {0};

   fp = fopen(filename, "r");
   if (fp == NULL)
      return 0;

   lines = fgets(temp, 64, fp);
   fclose(fp);

   if (lines != NULL)
   {
      // '0':생성, '1':ACK수신, '2':NAK수신, '3':응답없음, '4':서버와연결끊어짐, '5':기타
      if ( temp[0] == '0' || temp[0] == '3' || temp[0] == '4' || temp[0] == '5' )
      {  // 자동전송 대상 찾았음
         return 1;
      }
   }
   return 0;
}


Make_PowerCut_DataN(time_t tick1, time_t tick2, int dtype)
{
   struct tm   *lt_make;
   struct tm   curtime;
   time_t      ticks_30make;

   int         i, j, k, ch, idx, ret;

   REPORTDATA  *M5Data;
   REPORTDATA  *M30Data;
   STATUSData  *M5Status;
   STATUSData  *M30Status;
   ChimneyData *CData;

   char        datetime[20] = {0};
   char        filename[64] = {0};
   FILE        *fp = NULL;
   char        temp[128] = {0};

   lt_make = localtime(&tick1);
   curtime.tm_year = lt_make->tm_year;
   curtime.tm_mon  = lt_make->tm_mon;
   curtime.tm_mday = lt_make->tm_mday;
   curtime.tm_hour = lt_make->tm_hour;
   curtime.tm_min  = lt_make->tm_min;
   curtime.tm_sec  = lt_make->tm_sec;

   if ( (curtime.tm_min % 5) == 4 ) // 4,9,14,19,24,29,34,39,44,49,54,59 분
   {
      // 전원단절구간자료 생성 (5분자료, 30분자료)
      printf("CLIENTA:START:Creat Data5min:%04d-%02d-%02d %02d:%02d:%02d\n", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 4, curtime.tm_sec);
      i = curtime.tm_mon + 1 - 1;
      j = curtime.tm_mday - 1;
      k = Calc_0_287(curtime.tm_hour, curtime.tm_min - 4);
      make_5min_data((curtime.tm_min%30) / 5, k);

      for(idx = 0;  idx < MAX_SS;  idx++)
      {
         if(strcmp(tempSmoke[idx], "null") == 0)
            continue;

         CData = &ChimData[idx];
         M5Data = &data5minA;
         if(tick2 > (tick1-300) && dtype == 0) 
         {
            if(transmode[0] == 0 && TransTime[0] == 9999)   M5Data->Process = '1';
            else                                            M5Data->Process = '3';
         }
         else                                               M5Data->Process = 'B';

         sprintf(datetime, "%02d%02d%02d%02d%02d", curtime.tm_year + 1900 - 2000, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 4);
         strncpy(M5Data->Datetime, datetime, 10);
         for( ch = 0; ch < MAX_CH; ch++ )
         {
            if((AdcInfoInt[ch].Chimney & (1 << idx)) == 0)
               continue;
      
            M5Status = &CData->Rep5Min[(curtime.tm_min%30) / 5].Status[ch];
            if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
      
            if ( M5Status->State != 0xFF && M5Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
            {
               if(M5Status->FacCode[0]  == 'E' || M5Status->FacCode[0]  == 'P' || M5Status->FacCode[0]  == 'F')   strncpy(M5Data->Item[ch].Fcode, M5Status->FacCode, 5);
               if(M5Status->PFacCode[0] == 'E' || M5Status->PFacCode[0] == 'P' || M5Status->PFacCode[0] == 'F')   strncpy(M5Data->Item[ch].Pcode, M5Status->PFacCode, 5);
            
               sprintf(M5Data->Item[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
               //strncpy(M5Data->Item[ch].Mvalue, "  0.00", 6);
            
               if(CData->CHInfo[ch].CType == 0) M5Data->Item[ch].Icode = ' ';
               else                             M5Data->Item[ch].Icode = AdcInfoInt[ch].Type[1];   // 측정항목
            
               M5Data->Item[ch].Dstate = M5Status->State + '0';                     // 자료상태 : 전원단절
               M5Data->Item[ch].Rstate = '0';                                       // 가동상태 : 미가동
               if(CData->CHInfo[ch].CKind == 0 && CData->CHInfo[ch].CType == 4 )    // 배출시설이면서 측정항목이 대표전류
                  M5Data->Item[ch].Pstate = '1';                                    // 방지시설정상여부 : 정상
               else
                  M5Data->Item[ch].Pstate = '3';                                    // 방지시설정상여부 : 해당없음
            }
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(E5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M5Status = &E5Min[idx][(curtime.tm_min%30) / 5].Status;
            if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
   
            if(M5Status->FacCode[0]  == 'E') strncpy(M5Data->EItem[idx].Fcode, M5Status->FacCode, 5);
            else                             strncpy(M5Data->EItem[idx].Fcode, "     ", 5);
            if(M5Status->PFacCode[0] == 'E' || M5Status->PFacCode[0] == 'P' || M5Status->PFacCode[0] == 'F')
               strncpy(M5Data->EItem[idx].Pcode, M5Status->PFacCode, 5);
            else
               strncpy(M5Data->EItem[idx].Pcode, "     ", 5);
            sprintf(M5Data->EItem[idx].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
            M5Data->EItem[idx].Icode = 'A';                           // 측정항목
            M5Data->EItem[idx].Dstate = M5Status->State + '0';        // 자료상태 : 전원단절
            M5Data->EItem[idx].Rstate = '0';                          // 가동상태 : 미가동
            M5Data->EItem[idx].Pstate = '1';                          // 방지시설정상여부 : 정상
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(F5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M5Status = &F5Min[idx][(curtime.tm_min%30) / 5].Status;
            if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
         
            if(M5Status->FacCode[0]  == 'F') strncpy(M5Data->FItem[idx].Fcode, M5Status->FacCode, 5);
            else                             strncpy(M5Data->FItem[idx].Fcode, "     ", 5);
            strncpy(M5Data->FItem[idx].Pcode, "     ", 5);
            sprintf(M5Data->FItem[idx].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
            M5Data->FItem[idx].Icode = 'A';                           // 측정항목
            M5Data->FItem[idx].Dstate = M5Status->State + '0';        // 자료상태 : 전원단절
            M5Data->FItem[idx].Rstate = '0';                          // 가동상태 : 미가동
            M5Data->FItem[idx].Pstate = '3';                          // 방지시설정상여부 : 정상
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(P5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         
         if(ret == 1)
         {
            M5Status = &P5Min[idx][(curtime.tm_min%30) / 5].Status;
            if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
         
            if(M5Status->FacCode[0]  == 'P') strncpy(M5Data->PItem[idx].Fcode, M5Status->FacCode, 5);
            else                             strncpy(M5Data->PItem[idx].Fcode, "     ", 5);
            strncpy(M5Data->PItem[idx].Pcode, "     ", 5);
            sprintf(M5Data->PItem[idx].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
            M5Data->PItem[idx].Icode = 'A';                           // 측정항목
            M5Data->PItem[idx].Dstate = M5Status->State + '0';        // 자료상태 : 전원단절
            M5Data->PItem[idx].Rstate = '0';                          // 가동상태 : 미가동
            M5Data->PItem[idx].Pstate = '3';                          // 방지시설정상여부 : 정상
         }
   
         sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], curtime.tm_mon + 1, curtime.tm_mday, k);
         fp = fopen(filename, "w");
         if ( fp != NULL )
         {
            if(tick2 > (tick1-300) && dtype == 0) 
            {
               if(transmode[idx] == 0 && TransTime[idx] == 9999)  fputs("1\n", fp);
               else
               {
                  TimeCStruct.tm_mon  = curtime.tm_mon;
                  TimeCStruct.tm_mday = curtime.tm_mday;
                  TimeCStruct.tm_hour = curtime.tm_hour;
                  TimeCStruct.tm_min  = curtime.tm_min;
                  TimeCFlag = 1;
                  fputs("0\n", fp);
               }
            }
            else                                                  fputs("B\n", fp);
   
            sprintf(temp, "%02d%02d%02d%02d%02d\n", curtime.tm_year + 1900 - 2000, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 4);
            fputs(temp, fp);
            for ( ch = 0; ch < MAX_CH; ch++ )
            {
               if((AdcInfoInt[ch].Chimney & (1 << idx)) == 0)
                  continue;

               if(CHInfo[ch].CType > 0 /*&& CHInfo[ch].CType != 6*/)
               {
                  char  temp1[10], temp2[10];
         
                  memset(temp, 0, sizeof(temp));
                  memset(temp1, 0, sizeof(temp1));
                  memset(temp2, 0, sizeof(temp2));
                  if ( strcmp(AdcInfoInt[ch].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ch].Facility, "\"\"") != 0 )  strncpy(temp1, M5Data->Item[ch].Fcode, 5);
                  else                                                                                                     strncpy(temp1, "     ", 5);
                  if ( strcmp(AdcInfoInt[ch].PFacility[idx], "\"null\"") != 0 && strcmp(AdcInfoInt[ch].PFacility[idx], "\"\"") != 0 )  strncpy(temp2, M5Data->Item[ch].Pcode, 5);
                  else                                                                                                                 strncpy(temp2, "     ", 5);
                  sprintf(temp, "%s,%s,%c%c%c%c%c%c,%c,%c,%c,%c\n", temp1, temp2, M5Data->Item[ch].Mvalue[0], M5Data->Item[ch].Mvalue[1],
                          M5Data->Item[ch].Mvalue[2], M5Data->Item[ch].Mvalue[3], M5Data->Item[ch].Mvalue[4], M5Data->Item[ch].Mvalue[5], 
                          M5Data->Item[ch].Icode, M5Data->Item[ch].Dstate, M5Data->Item[ch].Rstate, M5Data->Item[ch].Pstate);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(E5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               char  temp1[10], temp2[10];
               
               memset(temp, 0, sizeof(temp));
               memset(temp1, 0, sizeof(temp1));
               memset(temp2, 0, sizeof(temp2));
               strncpy(temp1, M5Data->EItem[idx].Fcode, 5);
               strncpy(temp2, M5Data->EItem[idx].Pcode, 5);
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M5Data->EItem[idx].Mvalue, M5Data->EItem[idx].Icode,
                       M5Data->EItem[idx].Dstate, M5Data->EItem[idx].Rstate, M5Data->EItem[idx].Pstate);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(F5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               char  temp1[10], temp2[10];
               
               memset(temp, 0, sizeof(temp));
               memset(temp1, 0, sizeof(temp1));
               memset(temp2, 0, sizeof(temp2));
               strncpy(temp1, M5Data->FItem[idx].Fcode, 5);
               strncpy(temp2, M5Data->FItem[idx].Pcode, 5);
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M5Data->FItem[idx].Mvalue, M5Data->FItem[idx].Icode,
                       M5Data->FItem[idx].Dstate, M5Data->FItem[idx].Rstate, M5Data->FItem[idx].Pstate);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(P5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               char  temp1[10], temp2[10];
               
               memset(temp, 0, sizeof(temp));
               memset(temp1, 0, sizeof(temp1));
               memset(temp2, 0, sizeof(temp2));
               strncpy(temp1, M5Data->PItem[idx].Fcode, 5);
               strncpy(temp2, M5Data->PItem[idx].Pcode, 5);
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M5Data->PItem[idx].Mvalue, M5Data->PItem[idx].Icode,
                       M5Data->PItem[idx].Dstate, M5Data->PItem[idx].Rstate, M5Data->PItem[idx].Pstate);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
            fclose(fp);
         }
   
         if(dtype == 0)
         {
            printf("CLIENTA:START:Creat tofhFIV:%04d-%02d-%02d %02d:%02d:%02d\n", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 4, curtime.tm_sec);
            tofhFIV[idx][i][j].Process = '0';
            sprintf(tofhFIV[idx][i][j].Year, "%04d%02d%02d", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday);
            if(strncmp(tofhFIV[idx][i][j].Data[k].Time, "HHMM", 4) == 0)
            {
               tofhFIV[idx][i][j].Count += 1;
               sprintf(tofhFIV[idx][i][j].Data[k].Time, "%02d%02d", curtime.tm_hour, curtime.tm_min - 4);
            }
            sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[idx], i + 1, j + 1); // filename ==> "/tofhF/01/01/tofhF.txt"
            fp = fopen(filename, "w");
            if ( fp != NULL )
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "0\n%s\n%3d\n", tofhFIV[idx][i][j].Year, tofhFIV[idx][i][j].Count);
               fputs(temp, fp);
               for ( ch = 0; ch < 288; ch++ )
               {
                  memset(temp, 0, sizeof(temp));
                  sprintf(temp, "%s\n", &tofhFIV[idx][i][j].Data[ch].Time);
                  fputs(temp, fp);
               }
               fclose(fp);
            }
         }
   
         if ( (curtime.tm_min % 30) == 29 )  // 29,59 분
         {
            printf("CLIENTA:START:Creat Data30min:%04d-%02d-%02d %02d:%02d:%02d\n", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 29, curtime.tm_sec);
            i = curtime.tm_mon + 1 - 1;
            j = curtime.tm_mday - 1;
            k = Calc_0_47(curtime.tm_hour, curtime.tm_min - 29);
            make_30min_data();
            M30Data = &data30minA;
            if(tick2 > (tick1-1800) && dtype == 0)
            {
               if(transmode[0] == 2 && TransTime[0] == 9999)   M30Data->Process = '1';
               else                                            M30Data->Process = '3';
            }
            else                                               M30Data->Process = 'B';


            sprintf(datetime, "%02d%02d%02d%02d%02d", curtime.tm_year + 1900 - 2000, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 29);
            strncpy(M30Data->Datetime, datetime, 10);
            for ( ch = 0; ch < MAX_CH; ch++ )
            {
               if((AdcInfoInt[ch].Chimney & (1 << idx)) == 0)
                  continue;

               //if(ChkCType6(ch) == 0)  continue;
      
               M30Status = &CData->Rep30Min.Status[ch];
               if(M30Status->State == 4 || M30Status->State == 2) M30Status->Value = 0;
      
               if ( M30Status->State != 0xFF && M30Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
               {
                  if(M30Status->FacCode[0]  == 'E' || M30Status->FacCode[0]  == 'P' || M30Status->FacCode[0]  == 'F')   strncpy(M30Data->Item[ch].Fcode, M30Status->FacCode, 5);
                  if(M30Status->PFacCode[0] == 'E' || M30Status->PFacCode[0] == 'P' || M30Status->PFacCode[0] == 'F')   strncpy(M30Data->Item[ch].Pcode, M30Status->PFacCode, 5);
               
                  sprintf(M30Data->Item[ch].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
                  //strncpy(M30Data->Item[ch].Mvalue, "  0.00", 6);
               
                  if(CData->CHInfo[ch].CType == 0)  M30Data->Item[ch].Icode = ' ';
                  else                              M30Data->Item[ch].Icode = AdcInfoInt[ch].Type[1];   // 측정항목
               
                  M30Data->Item[ch].Dstate = (char)(M30Status->State + '0');       // 자료상태
                  M30Data->Item[ch].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
                  if(CHInfo[ch].CKind == 0 && CHInfo[ch].CType == 4 )      // 배출시설이면서 측정항목이 대표전류
                     M30Data->Item[ch].Pstate = '1';                        // 방지시설정상여부 : 정상
                  else
                     M30Data->Item[ch].Pstate = '3';                        // 방지시설정상여부 : 해당없음
                  //M30Data->Item[ch].Dstate = (char)(M30Status->State + '0');       // 자료상태
                  //M30Data->Item[ch].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
                  //M30Data->Item[ch].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
               }
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(E30Min[idx].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               M30Status = &E30Min[idx].Status;
               if(M30Status->State == 4 || M30Status->State == 2) M30Status->Value = 0;
               if ( M30Status->State != 0xFF && M30Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
               {
                  if(M30Status->FacCode[0]  == 'E')   strncpy(M30Data->EItem[idx].Fcode, M30Status->FacCode, 5);
                  else                                strncpy(M30Data->EItem[idx].Fcode, "     ", 5);
                  if(M30Status->PFacCode[0] == 'E' || M30Status->PFacCode[0] == 'P' || M30Status->PFacCode[0] == 'F')
                     strncpy(M30Data->EItem[idx].Pcode, M30Status->PFacCode, 5);
                  else
                     strncpy(M30Data->EItem[idx].Pcode, "     ", 5);
                  sprintf(M30Data->EItem[idx].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
                  M30Data->EItem[idx].Icode = 'A';                                   // 측정항목
                  M30Data->EItem[idx].Dstate = (char)(M30Status->State + '0');       // 자료상태
                  M30Data->EItem[idx].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
                  M30Data->EItem[idx].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
               }
            }
         
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(F30Min[idx].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               M30Status = &F30Min[idx].Status;
               if(M30Status->State == 4 || M30Status->State == 2) M30Status->Value = 0;
               if ( M30Status->State != 0xFF && M30Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
               {
                  if(M30Status->FacCode[0]  == 'F')   strncpy(M30Data->FItem[idx].Fcode, M30Status->FacCode, 5);
                  else                                strncpy(M30Data->FItem[idx].Fcode, "     ", 5);
                  strncpy(M30Data->FItem[idx].Pcode, "     ", 5);
                  sprintf(M30Data->FItem[idx].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
                  M30Data->FItem[idx].Icode = 'A';                                   // 측정항목
                  M30Data->FItem[idx].Dstate = (char)(M30Status->State + '0');       // 자료상태
                  M30Data->FItem[idx].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
                  M30Data->FItem[idx].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
               }
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(P30Min[idx].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               M30Status = &P30Min[idx].Status;
               if(M30Status->State == 4 || M30Status->State == 2) M30Status->Value = 0;
               if ( M30Status->State != 0xFF && M30Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
               {
                  if(M30Status->FacCode[0]  == 'P')   strncpy(M30Data->PItem[idx].Fcode, M30Status->FacCode, 5);
                  else                                strncpy(M30Data->PItem[idx].Fcode, "     ", 5);
                  strncpy(M30Data->PItem[idx].Pcode, "     ", 5);
                  sprintf(M30Data->PItem[idx].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
                  M30Data->PItem[idx].Icode = 'A';                                   // 측정항목
                  M30Data->PItem[idx].Dstate = (char)(M30Status->State + '0');       // 자료상태
                  M30Data->PItem[idx].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
                  M30Data->PItem[idx].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
               }
            }

            sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], curtime.tm_mon + 1, curtime.tm_mday, k);
            fp = fopen(filename, "w");
            if ( fp != NULL )
            {
               if(tick2 > (tick1-1800) && dtype == 0) 
               {
                  if(transmode[idx] == 2 && TransTime[idx] == 9999)  fputs("1\n", fp);
                  //else                                               fputs("0\n", fp);
                  else
                  {
                     TimeCStruct.tm_mon  = curtime.tm_mon;
                     TimeCStruct.tm_mday = curtime.tm_mday;
                     TimeCStruct.tm_hour = curtime.tm_hour;
                     TimeCStruct.tm_min  = curtime.tm_min;
                     TimeCFlag |= 2;
                     fputs("0\n", fp);
                  }
               }
               else                                                  fputs("B\n", fp);

               sprintf(temp, "%02d%02d%02d%02d%02d\n", curtime.tm_year + 1900 - 2000, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 29);
               fputs(temp, fp);
               for ( ch = 0; ch < MAX_CH; ch++ )
               {
                  if((AdcInfoInt[ch].Chimney & (1 << idx)) == 0)
                     continue;

                  if (CData->CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
                  {
                     char  temp1[10], temp2[10];
            
                     memset(temp, 0, sizeof(temp));
                     memset(temp1, 0, sizeof(temp1));
                     memset(temp2, 0, sizeof(temp2));
                     if ( strcmp(AdcInfoInt[ch].Facility, "\"null\"") != 0 && strcmp(AdcInfoInt[ch].Facility, "\"\"") != 0 )  strncpy(temp1, M30Data->Item[ch].Fcode, 5);
                     else                                                                                                     strncpy(temp1, "     ", 5);
                     if ( strcmp(AdcInfoInt[ch].PFacility[idx], "\"null\"") != 0 && strcmp(AdcInfoInt[ch].PFacility[idx], "\"\"") != 0 )  strncpy(temp2, M30Data->Item[ch].Pcode, 5);
                     else                                                                                                                 strncpy(temp2, "     ", 5);
                     sprintf(temp, "%s,%s,%c%c%c%c%c%c,%c,%c,%c,%c\n", temp1, temp2,   M30Data->Item[ch].Mvalue[0], M30Data->Item[ch].Mvalue[1],
                             M30Data->Item[ch].Mvalue[2], M30Data->Item[ch].Mvalue[3], M30Data->Item[ch].Mvalue[4], M30Data->Item[ch].Mvalue[5], 
                             M30Data->Item[ch].Icode, M30Data->Item[ch].Dstate, M30Data->Item[ch].Rstate, M30Data->Item[ch].Pstate);
                     fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                  }
               }
   
               ret = 0;
               for(ch = 0;  ch < 4;  ch++)
               {
                  if(E30Min[idx].Trans[ch] & 0x80)
                  {
                     ret = 1;
                     break;
                  }
               }
               if(ret == 1)
               {
                  char  temp1[10], temp2[10];
                  
                  memset(temp, 0, sizeof(temp));
                  memset(temp1, 0, sizeof(temp1));
                  memset(temp2, 0, sizeof(temp2));
                  strncpy(temp1, M30Data->EItem[idx].Fcode, 5);
                  strncpy(temp2, M30Data->EItem[idx].Pcode, 5);
                  sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M30Data->EItem[idx].Mvalue, M30Data->EItem[idx].Icode,
                          M30Data->EItem[idx].Dstate, M30Data->EItem[idx].Rstate, M30Data->EItem[idx].Pstate);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
               
               ret = 0;
               for(ch = 0;  ch < 4;  ch++)
               {
                  if(F30Min[idx].Trans[ch] & 0x80)
                  {
                     ret = 1;
                     break;
                  }
               }
               if(ret == 1)
               {
                  char  temp1[10], temp2[10];
                  
                  memset(temp, 0, sizeof(temp));
                  memset(temp1, 0, sizeof(temp1));
                  memset(temp2, 0, sizeof(temp2));
                  strncpy(temp1, M30Data->FItem[idx].Fcode, 5);
                  strncpy(temp2, M30Data->FItem[idx].Pcode, 5);
                  sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M30Data->FItem[idx].Mvalue, M30Data->FItem[idx].Icode,
                          M30Data->FItem[idx].Dstate, M30Data->FItem[idx].Rstate, M30Data->FItem[idx].Pstate);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
               
               ret = 0;
               for(ch = 0;  ch < 4;  ch++)
               {
                  if(P30Min[idx].Trans[ch] & 0x80)
                  {
                     ret = 1;
                     break;
                  }
               }
               if(ret == 1)
               {
                  char  temp1[10], temp2[10];
                  
                  memset(temp, 0, sizeof(temp));
                  memset(temp1, 0, sizeof(temp1));
                  memset(temp2, 0, sizeof(temp2));
                  strncpy(temp1, M30Data->PItem[idx].Fcode, 5);
                  strncpy(temp2, M30Data->PItem[idx].Pcode, 5);
                  sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M30Data->PItem[idx].Mvalue, M30Data->PItem[idx].Icode,
                          M30Data->PItem[idx].Dstate, M30Data->PItem[idx].Rstate, M30Data->PItem[idx].Pstate);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
               fclose(fp);
            }
   
            if(dtype == 0)
            {
               printf("CLIENTA:START:Creat tofhHAF:%04d-%02d-%02d %02d:%02d:%02d\n", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 29, curtime.tm_sec);
               tofhHAF[idx][i][j].Process = '0';
               sprintf(tofhHAF[idx][i][j].Year, "%04d%02d%02d", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday);
               if(strncmp(tofhHAF[idx][i][j].Data[k].Time, "HHMM", 4) == 0)
               {
                  tofhHAF[idx][i][j].Count += 1;
                  sprintf(tofhHAF[idx][i][j].Data[k].Time, "%02d%02d", curtime.tm_hour, curtime.tm_min - 29);
               }
               sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[idx], i + 1, j + 1); // filename ==> "/tofhH/01/01/tofhH.txt"
               fp = fopen(filename, "w");
               if ( fp != NULL )
               {
                  memset(temp, 0, sizeof(temp));
                  sprintf(temp, "0\n%s\n%3d\n", tofhHAF[idx][i][j].Year, tofhHAF[idx][i][j].Count);
                  fputs(temp, fp);
                  for ( ch = 0; ch < 48; ch++ )
                  {
                     memset(temp, 0, sizeof(temp));
                     sprintf(temp, "%s\n", &tofhHAF[idx][i][j].Data[ch].Time);
                     fputs(temp, fp);
                  }
                  fclose(fp);
               }
            }
         }
      }
   
      fp = fopen("/alive/datetime.txt", "w");
      if ( fp != NULL )
      {
         if ( curtime.tm_min == 59 )  // (cur_time.tm_sec == 56)
         {
            ticks_30make = (tick1 + 4);
            lt_make = localtime(&ticks_30make);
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
}

Make_PowerCut_Data(time_t tick1, time_t tick2, int dtype)
{
   struct tm   *lt_make;
   struct tm   curtime;
   time_t      ticks_30make;

   int         i, j, k, ch, idx, ret;

   REPORTDATA  *M5Data;
   REPORTDATA  *M30Data;
   STATUSData  *M5Status;
   STATUSData  *M30Status;
   ChimneyData *CData;

   char        datetime[20] = {0};
   char        filename[64] = {0};
   FILE        *fp = NULL;
   char        temp[128] = {0};

   lt_make = localtime(&tick1);
   curtime.tm_year = lt_make->tm_year;
   curtime.tm_mon  = lt_make->tm_mon;
   curtime.tm_mday = lt_make->tm_mday;
   curtime.tm_hour = lt_make->tm_hour;
   curtime.tm_min  = lt_make->tm_min;
   curtime.tm_sec  = lt_make->tm_sec;

   if ( (curtime.tm_min % 5) == 4 ) // 4,9,14,19,24,29,34,39,44,49,54,59 분
   {
      // 전원단절구간자료 생성 (5분자료, 30분자료)
      printf("CLIENTA:START:Creat Data5min:%04d-%02d-%02d %02d:%02d:%02d\n", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 4, curtime.tm_sec);
      i = curtime.tm_mon + 1 - 1;
      j = curtime.tm_mday - 1;
      k = Calc_0_287(curtime.tm_hour, curtime.tm_min - 4);
      make_5min_data((curtime.tm_min%30) / 5, k);

      M5Data = &data5minA;
      sprintf(datetime, "%02d%02d%02d%02d%02d", curtime.tm_year + 1900 - 2000, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 4);
      strncpy(M5Data->Datetime, datetime, 10);
      for( ch = 0; ch < MAX_CH; ch++ )
      {
         //if(ChkCType6(ch) == 0)  continue;
   
         M5Status = &Rep5Min[(curtime.tm_min%30) / 5].Status[ch];
         if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
   
         if ( M5Status->State != 0xFF && M5Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
         {
            if(M5Status->FacCode[0]  == 'E' || M5Status->FacCode[0]  == 'P' || M5Status->FacCode[0]  == 'F')   strncpy(M5Data->Item[ch].Fcode, M5Status->FacCode, 5);
            if(M5Status->PFacCode[0] == 'E' || M5Status->PFacCode[0] == 'P' || M5Status->PFacCode[0] == 'F')   strncpy(M5Data->Item[ch].Pcode, M5Status->PFacCode, 5);
         
            sprintf(M5Data->Item[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
            //strncpy(M5Data->Item[ch].Mvalue, "  0.00", 6);
         
            if(CHInfo[ch].CType == 0)  M5Data->Item[ch].Icode = ' ';
            else                       M5Data->Item[ch].Icode = AdcInfo[ch].Type[1];   // 측정항목
         
            M5Data->Item[ch].Dstate = M5Status->State + '0';         // 자료상태 : 전원단절
            M5Data->Item[ch].Rstate = '0';                           // 가동상태 : 미가동
            if(CHInfo[ch].CKind == 0 && CHInfo[ch].CType == 4 )      // 배출시설이면서 측정항목이 대표전류
               M5Data->Item[ch].Pstate = '1';                        // 방지시설정상여부 : 정상
            else
               M5Data->Item[ch].Pstate = '3';                        // 방지시설정상여부 : 해당없음
         }
      }

      for( ch = 0; ch < MAX_SS; ch++ )
      {
         if(strcmp(tempSmoke[ch], "null") == 0)
            continue;
   
         ret = 0;
         for(idx = 0;  idx < 4;  idx++)
         {
            if(E5Min[ch][(curtime.tm_min%30) / 5].Trans[idx] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M5Status = &E5Min[ch][(curtime.tm_min%30) / 5].Status;
            if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
   
            if(M5Status->FacCode[0]  == 'E') strncpy(M5Data->EItem[ch].Fcode, M5Status->FacCode, 5);
            else                             strncpy(M5Data->EItem[ch].Fcode, "     ", 5);
            if(M5Status->PFacCode[0] == 'E' || M5Status->PFacCode[0] == 'P' || M5Status->PFacCode[0] == 'F')
               strncpy(M5Data->EItem[ch].Pcode, M5Status->PFacCode, 5);
            else
               strncpy(M5Data->EItem[ch].Pcode, "     ", 5);
            sprintf(M5Data->EItem[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
            M5Data->EItem[ch].Icode = 'A';                           // 측정항목
            M5Data->EItem[ch].Dstate = M5Status->State + '0';        // 자료상태 : 전원단절
            M5Data->EItem[ch].Rstate = '0';                          // 가동상태 : 미가동
            M5Data->EItem[ch].Pstate = '1';                          // 방지시설정상여부 : 정상
         }
   
         ret = 0;
         for(idx = 0;  idx < 4;  idx++)
         {
            if(F5Min[ch][(curtime.tm_min%30) / 5].Trans[idx] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M5Status = &F5Min[ch][(curtime.tm_min%30) / 5].Status;
            if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
         
            if(M5Status->FacCode[0]  == 'F') strncpy(M5Data->FItem[ch].Fcode, M5Status->FacCode, 5);
            else                             strncpy(M5Data->FItem[ch].Fcode, "     ", 5);
            strncpy(M5Data->FItem[ch].Pcode, "     ", 5);
            sprintf(M5Data->FItem[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
            M5Data->FItem[ch].Icode = 'A';                           // 측정항목
            M5Data->FItem[ch].Dstate = M5Status->State + '0';        // 자료상태 : 전원단절
            M5Data->FItem[ch].Rstate = '0';                          // 가동상태 : 미가동
            M5Data->FItem[ch].Pstate = '3';                          // 방지시설정상여부 : 정상
         }
   
         ret = 0;
         for(idx = 0;  idx < 4;  idx++)
         {
            if(P5Min[ch][(curtime.tm_min%30) / 5].Trans[idx] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         
         if(ret == 1)
         {
            M5Status = &P5Min[ch][(curtime.tm_min%30) / 5].Status;
            if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
         
            if(M5Status->FacCode[0]  == 'P') strncpy(M5Data->PItem[ch].Fcode, M5Status->FacCode, 5);
            else                             strncpy(M5Data->PItem[ch].Fcode, "     ", 5);
            strncpy(M5Data->PItem[ch].Pcode, "     ", 5);
            sprintf(M5Data->PItem[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
            M5Data->PItem[ch].Icode = 'A';                           // 측정항목
            M5Data->PItem[ch].Dstate = M5Status->State + '0';        // 자료상태 : 전원단절
            M5Data->PItem[ch].Rstate = '0';                          // 가동상태 : 미가동
            M5Data->PItem[ch].Pstate = '3';                          // 방지시설정상여부 : 정상
         }
      }
   
      for(idx = 0;  idx < MAX_SS;  idx++)
      {
         if(strcmp(tempSmoke[idx], "null") == 0)
            continue;
   
         if(tick2 > (tick1-300) && dtype == 0) 
         {
            if(transmode[idx] == 0 && TransTime[idx] == 9999)  M5Data->Process = '1';
            else                                               M5Data->Process = '3';
         }
         else                                                  M5Data->Process = 'B';

         sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], curtime.tm_mon + 1, curtime.tm_mday, k);
         fp = fopen(filename, "w");
         if ( fp != NULL )
         {
            sprintf(temp, "%c\n", M5Data->Process);
            fputs(temp, fp);
   
            sprintf(temp, "%02d%02d%02d%02d%02d\n", curtime.tm_year + 1900 - 2000, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 4);
            fputs(temp, fp);
            for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
            {
               if(CHInfo[ch].CType > 0 /*&& CHInfo[ch].CType != 6*/)
               {
                  char  temp1[10], temp2[10];
         
                  memset(temp, 0, sizeof(temp));
                  memset(temp1, 0, sizeof(temp1));
                  memset(temp2, 0, sizeof(temp2));
                  if ( strcmp(AdcInfo[ch].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ch].Facility, "\"\"") != 0 )  strncpy(temp1, M5Data->Item[ch].Fcode, 5);
                  else                                                                                               strncpy(temp1, "     ", 5);
                  if ( strcmp(AdcInfo[ch].PFacility, "\"null\"") != 0 && strcmp(AdcInfo[ch].PFacility, "\"\"") != 0 )   strncpy(temp2, M5Data->Item[ch].Pcode, 5);
                  else                                                                                                  strncpy(temp2, "     ", 5);
                  sprintf(temp, "%s,%s,%c%c%c%c%c%c,%c,%c,%c,%c\n", temp1, temp2, M5Data->Item[ch].Mvalue[0], M5Data->Item[ch].Mvalue[1],
                          M5Data->Item[ch].Mvalue[2], M5Data->Item[ch].Mvalue[3], M5Data->Item[ch].Mvalue[4], M5Data->Item[ch].Mvalue[5], 
                          M5Data->Item[ch].Icode, M5Data->Item[ch].Dstate, M5Data->Item[ch].Rstate, M5Data->Item[ch].Pstate);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(E5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               char  temp1[10], temp2[10];
               
               memset(temp, 0, sizeof(temp));
               memset(temp1, 0, sizeof(temp1));
               memset(temp2, 0, sizeof(temp2));
               strncpy(temp1, M5Data->EItem[idx].Fcode, 5);
               strncpy(temp2, M5Data->EItem[idx].Pcode, 5);
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M5Data->EItem[idx].Mvalue, M5Data->EItem[idx].Icode,
                       M5Data->EItem[idx].Dstate, M5Data->EItem[idx].Rstate, M5Data->EItem[idx].Pstate);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(F5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               char  temp1[10], temp2[10];
               
               memset(temp, 0, sizeof(temp));
               memset(temp1, 0, sizeof(temp1));
               memset(temp2, 0, sizeof(temp2));
               strncpy(temp1, M5Data->FItem[idx].Fcode, 5);
               strncpy(temp2, M5Data->FItem[idx].Pcode, 5);
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M5Data->FItem[idx].Mvalue, M5Data->FItem[idx].Icode,
                       M5Data->FItem[idx].Dstate, M5Data->FItem[idx].Rstate, M5Data->FItem[idx].Pstate);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(P5Min[idx][(curtime.tm_min%30) / 5].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               char  temp1[10], temp2[10];
               
               memset(temp, 0, sizeof(temp));
               memset(temp1, 0, sizeof(temp1));
               memset(temp2, 0, sizeof(temp2));
               strncpy(temp1, M5Data->PItem[idx].Fcode, 5);
               strncpy(temp2, M5Data->PItem[idx].Pcode, 5);
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M5Data->PItem[idx].Mvalue, M5Data->PItem[idx].Icode,
                       M5Data->PItem[idx].Dstate, M5Data->PItem[idx].Rstate, M5Data->PItem[idx].Pstate);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
            fclose(fp);
         }
   
         if(dtype == 0)
         {
            printf("CLIENTA:START:Creat tofhFIV:%04d-%02d-%02d %02d:%02d:%02d\n", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 4, curtime.tm_sec);
            tofhFIV[idx][i][j].Process = '0';
            sprintf(tofhFIV[idx][i][j].Year, "%04d%02d%02d", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday);
            if(strncmp(tofhFIV[idx][i][j].Data[k].Time, "HHMM", 4) == 0)
            {
               tofhFIV[idx][i][j].Count += 1;
               sprintf(tofhFIV[idx][i][j].Data[k].Time, "%02d%02d", curtime.tm_hour, curtime.tm_min - 4);
            }
            sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[idx], i + 1, j + 1); // filename ==> "/tofhF/01/01/tofhF.txt"
            fp = fopen(filename, "w");
            if ( fp != NULL )
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "0\n%s\n%3d\n", tofhFIV[idx][i][j].Year, tofhFIV[idx][i][j].Count);
               fputs(temp, fp);
               for ( ch = 0; ch < 288; ch++ )
               {
                  memset(temp, 0, sizeof(temp));
                  sprintf(temp, "%s\n", &tofhFIV[idx][i][j].Data[ch].Time);
                  fputs(temp, fp);
               }
               fclose(fp);
            }
         }
      }
   
      if ( (curtime.tm_min % 30) == 29 )  // 29,59 분
      {
         printf("CLIENTA:START:Creat Data30min:%04d-%02d-%02d %02d:%02d:%02d\n", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 29, curtime.tm_sec);
         i = curtime.tm_mon + 1 - 1;
         j = curtime.tm_mday - 1;
         k = Calc_0_47(curtime.tm_hour, curtime.tm_min - 29);
         make_30min_data();
         M30Data = &data30minA;
   
         sprintf(datetime, "%02d%02d%02d%02d%02d", curtime.tm_year + 1900 - 2000, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 29);
         strncpy(M30Data->Datetime, datetime, 10);
         for ( ch = 0; ch < MAX_CH; ch++ )
         {
            //if(ChkCType6(ch) == 0)  continue;
   
            M30Status = &Rep30Min.Status[ch];
            if(M30Status->State == 4 || M30Status->State == 2) M30Status->Value = 0;
   
            if ( M30Status->State != 0xFF && M30Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
            {
               if(M30Status->FacCode[0]  == 'E' || M30Status->FacCode[0]  == 'P' || M30Status->FacCode[0]  == 'F')   strncpy(M30Data->Item[ch].Fcode, M30Status->FacCode, 5);
               if(M30Status->PFacCode[0] == 'E' || M30Status->PFacCode[0] == 'P' || M30Status->PFacCode[0] == 'F')   strncpy(M30Data->Item[ch].Pcode, M30Status->PFacCode, 5);
            
               sprintf(M30Data->Item[ch].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
               //strncpy(M30Data->Item[ch].Mvalue, "  0.00", 6);
            
               if(CHInfo[ch].CType == 0)  M30Data->Item[ch].Icode = ' ';
               else                       M30Data->Item[ch].Icode = AdcInfo[ch].Type[1];   // 측정항목
            
               M30Data->Item[ch].Dstate = (char)(M30Status->State + '0');       // 자료상태
               M30Data->Item[ch].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
               M30Data->Item[ch].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
            }
         }
   
         for( ch = 0; ch < MAX_SS; ch++ )
         {
            if(strcmp(tempSmoke[ch], "null") == 0)
               continue;
   
            ret = 0;
            for(idx = 0;  idx < 4;  idx++)
            {
               if(E30Min[ch].Trans[idx] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               M30Status = &E30Min[ch].Status;
               if(M30Status->State == 4 || M30Status->State == 2) M30Status->Value = 0;
               if ( M30Status->State != 0xFF && M30Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
               {
                  if(M30Status->FacCode[0]  == 'E')   strncpy(M30Data->EItem[ch].Fcode, M30Status->FacCode, 5);
                  else                                strncpy(M30Data->EItem[ch].Fcode, "     ", 5);
                  if(M30Status->PFacCode[0] == 'E' || M30Status->PFacCode[0] == 'P' || M30Status->PFacCode[0] == 'F')
                     strncpy(M30Data->EItem[ch].Pcode, M30Status->PFacCode, 5);
                  else
                     strncpy(M30Data->EItem[ch].Pcode, "     ", 5);
                  sprintf(M30Data->EItem[ch].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
                  M30Data->EItem[ch].Icode = 'A';                                   // 측정항목
                  M30Data->EItem[ch].Dstate = (char)(M30Status->State + '0');       // 자료상태
                  M30Data->EItem[ch].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
                  M30Data->EItem[ch].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
               }
            }
         
            ret = 0;
            for(idx = 0;  idx < 4;  idx++)
            {
               if(F30Min[ch].Trans[idx] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               M30Status = &F30Min[ch].Status;
               if(M30Status->State == 4 || M30Status->State == 2) M30Status->Value = 0;
               if ( M30Status->State != 0xFF && M30Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
               {
                  if(M30Status->FacCode[0]  == 'F')   strncpy(M30Data->FItem[ch].Fcode, M30Status->FacCode, 5);
                  else                                strncpy(M30Data->FItem[ch].Fcode, "     ", 5);
                  strncpy(M30Data->FItem[ch].Pcode, "     ", 5);
                  sprintf(M30Data->FItem[ch].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
                  M30Data->FItem[ch].Icode = 'A';                                   // 측정항목
                  M30Data->FItem[ch].Dstate = (char)(M30Status->State + '0');       // 자료상태
                  M30Data->FItem[ch].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
                  M30Data->FItem[ch].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
               }
            }
   
            ret = 0;
            for(idx = 0;  idx < 4;  idx++)
            {
               if(P30Min[ch].Trans[idx] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               M30Status = &P30Min[ch].Status;
               if(M30Status->State == 4 || M30Status->State == 2) M30Status->Value = 0;
               if ( M30Status->State != 0xFF && M30Status->Operation != 0xFF )  // ADC채널정보의 측정항목 (0:사용안함) 배제
               {
                  if(M30Status->FacCode[0]  == 'P')   strncpy(M30Data->PItem[ch].Fcode, M30Status->FacCode, 5);
                  else                                strncpy(M30Data->PItem[ch].Fcode, "     ", 5);
                  strncpy(M30Data->PItem[ch].Pcode, "     ", 5);
                  sprintf(M30Data->PItem[ch].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
                  M30Data->PItem[ch].Icode = 'A';                                   // 측정항목
                  M30Data->PItem[ch].Dstate = (char)(M30Status->State + '0');       // 자료상태
                  M30Data->PItem[ch].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
                  M30Data->PItem[ch].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
               }
            }
         }
   
         for(idx = 0;  idx < MAX_SS;  idx++)
         {
            if(strcmp(tempSmoke[idx], "null") == 0)
               continue;
   
            if(tick2 > (tick1-1800) && dtype == 0) 
            {
               if(transmode[0] == 2 && TransTime[0] == 9999)   M30Data->Process = '1';
               else                                            M30Data->Process = '3';
            }
            else                                               M30Data->Process = 'B';

            sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], curtime.tm_mon + 1, curtime.tm_mday, k);
            fp = fopen(filename, "w");
            if ( fp != NULL )
            {
               sprintf(temp, "%c\n", M30Data->Process);
               fputs(temp, fp);
   
               sprintf(temp, "%02d%02d%02d%02d%02d\n", curtime.tm_year + 1900 - 2000, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 29);
               fputs(temp, fp);
               for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
               {
                  if (CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
                  {
                     char  temp1[10], temp2[10];
            
                     memset(temp, 0, sizeof(temp));
                     memset(temp1, 0, sizeof(temp1));
                     memset(temp2, 0, sizeof(temp2));
                     if ( strcmp(AdcInfo[ch].Facility, "\"null\"") != 0 && strcmp(AdcInfo[ch].Facility, "\"\"") != 0 )  strncpy(temp1, M30Data->Item[ch].Fcode, 5);
                     else                                                                                                                               strncpy(temp1, "     ", 5);
                     if ( strcmp(AdcInfo[ch].PFacility, "\"null\"") != 0 && strcmp(AdcInfo[ch].PFacility, "\"\"") != 0 )   strncpy(temp2, M30Data->Item[ch].Pcode, 5);
                     else                                                                                                                                  strncpy(temp2, "     ", 5);
                     sprintf(temp, "%s,%s,%c%c%c%c%c%c,%c,%c,%c,%c\n", temp1, temp2,   M30Data->Item[ch].Mvalue[0], M30Data->Item[ch].Mvalue[1],
                             M30Data->Item[ch].Mvalue[2], M30Data->Item[ch].Mvalue[3], M30Data->Item[ch].Mvalue[4], M30Data->Item[ch].Mvalue[5], 
                             M30Data->Item[ch].Icode, M30Data->Item[ch].Dstate, M30Data->Item[ch].Rstate, M30Data->Item[ch].Pstate);
                     fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                  }
               }
   
               ret = 0;
               for(ch = 0;  ch < 4;  ch++)
               {
                  if(E30Min[idx].Trans[ch] & 0x80)
                  {
                     ret = 1;
                     break;
                  }
               }
               if(ret == 1)
               {
                  char  temp1[10], temp2[10];
                  
                  memset(temp, 0, sizeof(temp));
                  memset(temp1, 0, sizeof(temp1));
                  memset(temp2, 0, sizeof(temp2));
                  strncpy(temp1, M30Data->EItem[idx].Fcode, 5);
                  strncpy(temp2, M30Data->EItem[idx].Pcode, 5);
                  sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M30Data->EItem[idx].Mvalue, M30Data->EItem[idx].Icode,
                          M30Data->EItem[idx].Dstate, M30Data->EItem[idx].Rstate, M30Data->EItem[idx].Pstate);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
               
               ret = 0;
               for(ch = 0;  ch < 4;  ch++)
               {
                  if(F30Min[idx].Trans[ch] & 0x80)
                  {
                     ret = 1;
                     break;
                  }
               }
               if(ret == 1)
               {
                  char  temp1[10], temp2[10];
                  
                  memset(temp, 0, sizeof(temp));
                  memset(temp1, 0, sizeof(temp1));
                  memset(temp2, 0, sizeof(temp2));
                  strncpy(temp1, M30Data->FItem[idx].Fcode, 5);
                  strncpy(temp2, M30Data->FItem[idx].Pcode, 5);
                  sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M30Data->FItem[idx].Mvalue, M30Data->FItem[idx].Icode,
                          M30Data->FItem[idx].Dstate, M30Data->FItem[idx].Rstate, M30Data->FItem[idx].Pstate);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
               
               ret = 0;
               for(ch = 0;  ch < 4;  ch++)
               {
                  if(P30Min[idx].Trans[ch] & 0x80)
                  {
                     ret = 1;
                     break;
                  }
               }
               if(ret == 1)
               {
                  char  temp1[10], temp2[10];
                  
                  memset(temp, 0, sizeof(temp));
                  memset(temp1, 0, sizeof(temp1));
                  memset(temp2, 0, sizeof(temp2));
                  strncpy(temp1, M30Data->PItem[idx].Fcode, 5);
                  strncpy(temp2, M30Data->PItem[idx].Pcode, 5);
                  sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", temp1, temp2, M30Data->PItem[idx].Mvalue, M30Data->PItem[idx].Icode,
                          M30Data->PItem[idx].Dstate, M30Data->PItem[idx].Rstate, M30Data->PItem[idx].Pstate);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
               fclose(fp);
            }
   
            if(dtype == 0)
            {
               printf("CLIENTA:START:Creat tofhHAF:%04d-%02d-%02d %02d:%02d:%02d\n", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday, curtime.tm_hour, curtime.tm_min - 29, curtime.tm_sec);
               tofhHAF[idx][i][j].Process = '0';
               sprintf(tofhHAF[idx][i][j].Year, "%04d%02d%02d", curtime.tm_year + 1900, curtime.tm_mon + 1, curtime.tm_mday);
               if(strncmp(tofhHAF[idx][i][j].Data[k].Time, "HHMM", 4) == 0)
               {
                  tofhHAF[idx][i][j].Count += 1;
                  sprintf(tofhHAF[idx][i][j].Data[k].Time, "%02d%02d", curtime.tm_hour, curtime.tm_min - 29);
               }
               sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[idx], i + 1, j + 1); // filename ==> "/tofhH/01/01/tofhH.txt"
               fp = fopen(filename, "w");
               if ( fp != NULL )
               {
                  memset(temp, 0, sizeof(temp));
                  sprintf(temp, "0\n%s\n%3d\n", tofhHAF[idx][i][j].Year, tofhHAF[idx][i][j].Count);
                  fputs(temp, fp);
                  for ( ch = 0; ch < 48; ch++ )
                  {
                     memset(temp, 0, sizeof(temp));
                     sprintf(temp, "%s\n", &tofhHAF[idx][i][j].Data[ch].Time);
                     fputs(temp, fp);
                  }
                  fclose(fp);
               }
            }
         }
      }
   
      fp = fopen("/alive/datetime.txt", "w");
      if ( fp != NULL )
      {
         if ( curtime.tm_min == 59 )  // (cur_time.tm_sec == 56)
         {
            ticks_30make = (tick1 + 4);
            lt_make = localtime(&ticks_30make);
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
}

void *tcp_clientA(void *argument)
{
   struct tm  *lt_clientA;
   time_t     ticks_clientA;

   struct tm  *lt_make;
   time_t     ticks_make;

   struct tm  time_rcvd;
   time_t     ticks_rcvd;

   struct sockaddr_in  remote_addr;
   int                 sockfd;

   int         opt = 1;
   int         i, j, k, ch, idx;
   char        eot[2] = {0x04, 0x00};
   char        ack[2] = {0x06, 0x00};
   FILE        *fp = NULL;
   char        filename[64] = {0};
   char        filename1[64] = {0};
   char        filename2[64] = {0};
   char        temp[64] = {0};
   char        buff[16] = {0};
   char        length[5] = {0};
   char        ip[32] = {0};
   char        port[6] = {0};
	int         ret;

   int         clienta_fd = 0;
#if 0
   fd_set      readfds, temps;
#endif
   client_cmd_t   cmd;

   /* fifo open */
   if ((clienta_fd = open(CLIENTA_FIFO, O_RDONLY)) < 0)
   {
      printf("Client_A recive fifo for write open error:%d\n", errno);
      exit(1);
   }
   printf("Client_A is running.\n");
   #if 0
   FD_ZERO(&readfds);
   FD_SET(clienta_fd, &readfds);
   #endif
   while (1)
   {
      #if 0
      temps = readfds;
      if (select((clienta_fd + 1), &temps, NULL, NULL, (struct timeval *)NULL) < 0)
      {
         fprintf(stderr, "select error when data is received from Client A:%d\n", errno);
         continue;
      }

      if (FD_ISSET(clienta_fd, &temps) == 0)
         continue;
      #endif
      ret = read(clienta_fd, (char *)&(cmd), sizeof(client_cmd_t));
      if(ret < 0)
         continue;

      RemoveQutation(ServerIP, ip, strlen(ServerIP));
      sprintf(port, "%d", ServerPort);

      //---------------------------------------------------------------------------------------------------------------------------------------------------
      // 5분/30분자료 전송
      //---------------------------------------------------------------------------------------------------------------------------------------------------
      if ( cmd.event == 1 || cmd.event == 2 )
      {
         if(strcmp(tempSmoke[cmd.sscode], "null") == 0)
            continue;

         if ( transmode[cmd.sscode] == 1 || transmode[cmd.sscode] == 2 )	// transmode ==> 0:30분자료, 1:5분/30분자료, 2:5분자료
         {  //                                                                   ***             ***
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 5분자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            ticks_clientA = time(NULL) + TIMEGAP;	// (KST)
            lt_clientA = localtime(&ticks_clientA);
            printf("CLIENTA:%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_clientA->tm_year + 1900 - 2000, lt_clientA->tm_mon + 1, lt_clientA->tm_mday, lt_clientA->tm_hour, lt_clientA->tm_min, lt_clientA->tm_sec);

            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

               TransFlag[cmd.sscode] = 1;
               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  printf("CLIENTA:connect to server success\n");
                  sprintf(filename1, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr5);
                  printf("CLIENTA:filename1 = %s\n", filename1);
                  ret = sendA_tdah_from_file(sockfd, filename1, "FIV", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }															// FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 0; TransOKFlag[cmd.sscode] = 1; LinkStatus = 1; }   // ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 0; TransOKFlag[cmd.sscode] = 1; LinkStatus = 1; }   // NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 1; LinkStatus = 0; }   // 응답없음
                  else if ( ret == 4 ) { TransFlag[cmd.sscode] = 1; LinkStatus = 0; }                          // 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  LinkStatus = 0;
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);

                  sprintf(filename1, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr5);
                  write_12345_file(5, filename1);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
               sprintf(filename1, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr5);
               write_12345_file(5, filename1);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 5분자료 전송 끝 
            //---------------------------------------------------------------------------------------------------------------------------------------------------
         }

         if ( cmd.event == 2 )
         {
            if ( transmode[cmd.sscode] == 1 )   // transmode ==> 0:30분자료, 1:5분/30분자료, 2:5분자료
            {  //                                                       ****            ****
               //---------------------------------------------------------------------------------------------------------------------------------------------------
               // 30분자료 전송 시작
               //---------------------------------------------------------------------------------------------------------------------------------------------------
               ticks_clientA = time(NULL) + TIMEGAP;	// (KST)
               lt_clientA = localtime(&ticks_clientA);
               printf("CLIENTA:%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_clientA->tm_year + 1900 - 2000, lt_clientA->tm_mon + 1, lt_clientA->tm_mday, lt_clientA->tm_hour, lt_clientA->tm_min, lt_clientA->tm_sec);

               sockfd = socket(AF_INET, SOCK_STREAM, 0);
               if ( sockfd != -1 )
               {
                  //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
                  setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
                  memset(&remote_addr, 0, sizeof(remote_addr));
                  remote_addr.sin_family = AF_INET;
                  remote_addr.sin_addr.s_addr = inet_addr(ip);
                  remote_addr.sin_port = htons(atoi(port));
                  //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
          
                  TransFlag[cmd.sscode] = 1;
                  if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
                  {
                     //printf("CLIENTA:connect to server success\n");
                     sprintf(filename2, "%s/saveH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                     printf("CLIENTA:filename2 = %s\n", filename2);
                     ret = sendA_tdah_from_file(sockfd, filename2, "HAF", tempSmoke[cmd.sscode]);
                     if ( ret == -1 ) { ; }                                            // FILE Error
                     else if ( ret == 1 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 0; TransOKFlag[cmd.sscode] = 1; LinkStatus = 1; }   // ACK수신시
                     else if ( ret == 2 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 0; TransOKFlag[cmd.sscode] = 1; LinkStatus = 1; }   // NAK수신시
                     else if ( ret == 3 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 1; LinkStatus = 0; }   // 응답없음
                     else if ( ret == 4 ) { TransFlag[cmd.sscode] = 1; LinkStatus = 0; }                          // 서버와 연결 끊어짐
                     close(sockfd);
                  }
                  else
                  {
                     LinkStatus = 0;
                     printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                     close(sockfd);
                     sprintf(filename2, "%s/saveH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                     write_12345_file(5, filename2);
                  }
               }
               else
               {
                  printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
                  sprintf(filename2, "%s/saveH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                  write_12345_file(5, filename2);
               }
               //---------------------------------------------------------------------------------------------------------------------------------------------------
               // 30분자료 전송 끝 
               //---------------------------------------------------------------------------------------------------------------------------------------------------
            }
					
            if ( transmode[cmd.sscode] == 0 )	// transmode ==> 0:30분자료, 1:5분/30분자료, 2:5분자료
            {
               ticks_clientA = time(NULL) + TIMEGAP;  // (KST)
               lt_clientA = localtime(&ticks_clientA);
               printf("CLIENTA:%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_clientA->tm_year + 1900 - 2000, lt_clientA->tm_mon + 1, lt_clientA->tm_mday, lt_clientA->tm_hour, lt_clientA->tm_min, lt_clientA->tm_sec);

               //---------------------------------------------------------------------------------------------------------------------------------------------------
               // 30분자료 전송 시작
               //---------------------------------------------------------------------------------------------------------------------------------------------------
               sockfd = socket(AF_INET, SOCK_STREAM, 0);
               if ( sockfd != -1 )
               {
                  printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
                  setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
                  memset(&remote_addr, 0, sizeof(remote_addr));
                  remote_addr.sin_family = AF_INET;
                  remote_addr.sin_addr.s_addr = inet_addr(ip);
                  remote_addr.sin_port = htons(atoi(port));
                  printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
               
                  TransFlag[cmd.sscode] = 1;
                  if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
                  {
                     printf("CLIENTA:connect to server success\n");
                     sprintf(filename2, "%s/saveH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                     printf("CLIENTA:filename2 = %s\n", filename2);
                     ret = sendA_tdah_from_file(sockfd, filename2, "HAF", tempSmoke[cmd.sscode]);
                     if ( ret == -1 ) { ; }                                                           // FILE Error
                     else if ( ret == 1 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 0; TransOKFlag[cmd.sscode] = 1; LinkStatus = 1; }   // ACK수신시
                     else if ( ret == 2 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 0; TransOKFlag[cmd.sscode] = 1; LinkStatus = 1; }   // NAK수신시
                     else if ( ret == 3 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 1; LinkStatus = 0; }   // 응답없음
                     else if ( ret == 4 ) { TransFlag[cmd.sscode] = 1; LinkStatus = 0; close(sockfd); continue; } // 서버와 연결 끊어짐
                     close(sockfd);
                  }
                  else
                  {
                     LinkStatus = 0;
                     printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                     close(sockfd);
                     sprintf(filename2, "%s/saveH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                     write_12345_file(5, filename2);
                  }
               }
               else
               {
                  printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
                  sprintf(filename2, "%s/saveH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                  write_12345_file(5, filename2);
               }
               //---------------------------------------------------------------------------------------------------------------------------------------------------
               // 30분자료 전송 끝 
               //---------------------------------------------------------------------------------------------------------------------------------------------------

               //-----------------------------------------------------------------------------------------------------------------------------------------------
               // TNOH 전송여부 확인
               //-----------------------------------------------------------------------------------------------------------------------------------------------
               sprintf(filename2, "%s/tnohH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
               printf("CLIENTA:filename2 = %s\n", filename2);
               fp = fopen(filename2, "r");
               if ( fp != NULL )
               {
                  fclose(fp);
                  //-----------------------------------------------------------------------------------------------------------------------------------------------
                  // TNOH 전송 시작
                  //-----------------------------------------------------------------------------------------------------------------------------------------------
                  sockfd = socket(AF_INET, SOCK_STREAM, 0);
                  if ( sockfd != -1 )
                  {
                     //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
                     setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
                     memset(&remote_addr, 0, sizeof(remote_addr));
                     remote_addr.sin_family = AF_INET;
                     remote_addr.sin_addr.s_addr = inet_addr(ip);
                     remote_addr.sin_port = htons(atoi(port));
                     //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

                     if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
                     {
                        //printf("CLIENTA:connect to server success\n");
                        sprintf(filename2, "%s/tnohH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                        printf("CLIENTA:filename2 = %s\n", filename2);
                        ret = sendA_tnoh_from_file(sockfd, filename2, tempSmoke[cmd.sscode]);
                        if ( ret == -1 ) { ; }                            // FILE Error
                        else if ( ret == 1 ) { write(sockfd, eot, 1); }   // ACK수신시
                        else if ( ret == 2 ) { write(sockfd, eot, 1); }   // NAK수신시
                        else if ( ret == 3 ) { write(sockfd, eot, 1); }   // 응답없음
                        else if ( ret == 4 ) { close(sockfd); continue; } // 서버와 연결 끊어짐
                        close(sockfd);
                     }
                     else
                     {
                        printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                        close(sockfd);
                        sprintf(filename2, "%s/tnohH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                        write_12345_file(5, filename2);
                     }
                  }
                  else
                  {
                     printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
                     sprintf(filename2, "%s/tnohH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, cmd.ptr30);
                     write_12345_file(5, filename2);
                  }
                  //-----------------------------------------------------------------------------------------------------------------------------------------------
                  // TNOH 전송 완료
                  //-----------------------------------------------------------------------------------------------------------------------------------------------
							
                  //-----------------------------------------------------------------------------------------------------------------------------------------------
                  // 5분자료(6개) 전송 시작
                  //-----------------------------------------------------------------------------------------------------------------------------------------------
                  for(i = 0;  i < 6;  i++)
                  {
                     sockfd = socket(AF_INET, SOCK_STREAM, 0);
                     if ( sockfd != -1 )
                     {
                        setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
                        memset(&remote_addr, 0, sizeof(remote_addr));
                        remote_addr.sin_family = AF_INET;
                        remote_addr.sin_addr.s_addr = inet_addr(ip);
                        remote_addr.sin_port = htons(atoi(port));
                        if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
                        {
                           //printf("CLIENTA:connect to server success\n");
                           sprintf(filename1, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, (cmd.ptr30 * 6) + i);
                           printf("CLIENTA:filename1 = %s\n", filename1);
                           ret = sendA_tdah_from_file(sockfd, filename1, "FIV", tempSmoke[cmd.sscode]);
                           if ( ret == -1 ) { ; }                                                           // FILE Error
                           else if ( ret == 1 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 0; TransOKFlag[cmd.sscode] = 1; LinkStatus = 1; }   // ACK수신시
                           else if ( ret == 2 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 0; TransOKFlag[cmd.sscode] = 1; LinkStatus = 1; }   // NAK수신시
                           else if ( ret == 3 ) { write(sockfd, eot, 1); TransFlag[cmd.sscode] = 1; LinkStatus = 0; }   // 응답없음
                           else if ( ret == 4 ) { TransFlag[cmd.sscode] = 1; LinkStatus = 0; }                          // 서버와 연결 끊어짐
                           close(sockfd);
                        }
                        else
                        {
                           LinkStatus = 0;
                           printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                           close(sockfd);
                           sprintf(filename1, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, (cmd.ptr30 * 6) + i);
                           write_12345_file(5, filename1);
                        }
                     }
                     else
                     {
                        printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
                        sprintf(filename1, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], cmd.mon + 1, cmd.day + 1, (cmd.ptr30 * 6) + i);
                        write_12345_file(5, filename1);
                     }
                  }
                  //-----------------------------------------------------------------------------------------------------------------------------------------------
                  // 5분자료(6개) 전송 완료
                  //-----------------------------------------------------------------------------------------------------------------------------------------------
               }
            }//if ( transmode == 0 )
         }//if ( data_to_clientA_save == 2 )
      }//if ( data_to_clientA_save == 1 || data_to_clientA_save == 2 )

      //---------------------------------------------------------------------------------------------------------------------------------------------------
      // 일일마감자료 전송
      //---------------------------------------------------------------------------------------------------------------------------------------------------
      if ( cmd.event == 3 )
      {
         if ( transmode[cmd.sscode] == 0 )	// transmode ==> 0:30분자료, 1:5분/30분자료, 2:5분자료
         {	//                                   **********
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 30분자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            ticks_clientA = time(NULL) + TIMEGAP;	// (KST)
            lt_clientA = localtime(&ticks_clientA);
            printf("CLIENTA:%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_clientA->tm_year + 1900 - 2000, lt_clientA->tm_mon + 1, lt_clientA->tm_mday, lt_clientA->tm_hour, lt_clientA->tm_min, lt_clientA->tm_sec);

            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  //printf("CLIENTA:connect to server success\n");
                  sprintf(filename2, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  printf("CLIENTA:filename2 = %s\n", filename2);
                  ret = sendA_tddh_from_file(sockfd, filename2, "HAF", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }                               // FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); }	   // ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); }	   // NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); }	   // 응답없음
                  else if ( ret == 4 ) { ; }                           // 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);
                  sprintf(filename2, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  write_12345_file(5, filename2);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
               sprintf(filename2, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
               write_12345_file(5, filename2);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 30분자료 전송 끝 
            //---------------------------------------------------------------------------------------------------------------------------------------------------

            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 TOFH 30분 자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
            
               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  //printf("CLIENTA:connect to server success\n");
                  sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  ret = sendA_tofh_from_file(sockfd, filename, "HAF", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }                               // FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); }	   // ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); }	   // NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); }	   // 응답없음
                  else if ( ret == 4 ) { ; }                           // 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 TOFH 30분 자료 전송 끝
            //---------------------------------------------------------------------------------------------------------------------------------------------------
         }
         else if ( transmode[cmd.sscode] == 1 )	// transmode ==> 0:30분자료, 1:5분/30분자료, 2:5분자료
         {	//                                                     **************
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 5분자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            ticks_clientA = time(NULL) + TIMEGAP;	// (KST)
            lt_clientA = localtime(&ticks_clientA);
            printf("CLIENTA:%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_clientA->tm_year + 1900 - 2000, lt_clientA->tm_mon + 1, lt_clientA->tm_mday, lt_clientA->tm_hour, lt_clientA->tm_min, lt_clientA->tm_sec);

            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  sprintf(filename1, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  printf("CLIENTA:filename1 = %s\n", filename1);
                  ret = sendA_tddh_from_file(sockfd, filename1, "FIV", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }															// FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); ; }	// ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); ; }	// NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); ; }	// 응답없음
                  else if ( ret == 4 ) { ; }													// 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);
                  sprintf(filename1, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  write_12345_file(5, filename1);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
               sprintf(filename1, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
               write_12345_file(5, filename1);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 5분자료 전송 끝 
            //---------------------------------------------------------------------------------------------------------------------------------------------------

            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 30분자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            ticks_clientA = time(NULL) + TIMEGAP;	// (KST)
            lt_clientA = localtime(&ticks_clientA);
            printf("CLIENTA:%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_clientA->tm_year + 1900 - 2000, lt_clientA->tm_mon + 1, lt_clientA->tm_mday, lt_clientA->tm_hour, lt_clientA->tm_min, lt_clientA->tm_sec);

            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  //printf("CLIENTA:connect to server success\n");
                  sprintf(filename2, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  printf("CLIENTA:filename2 = %s\n", filename2);
                  ret = sendA_tddh_from_file(sockfd, filename2, "HAF", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }															// FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); ; }	// ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); ; }	// NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); ; }	// 응답없음
                  else if ( ret == 4 ) { ; }													// 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);
                  sprintf(filename2, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  write_12345_file(5, filename2);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
               sprintf(filename2, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
               write_12345_file(5, filename2);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 30분자료 전송 끝 
            //---------------------------------------------------------------------------------------------------------------------------------------------------

            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 TOFH 5분 자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
            
               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  //printf("CLIENTA:connect to server success\n");
                  sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  ret = sendA_tofh_from_file(sockfd, filename, "FIV", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }                               // FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); }	   // ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); }	   // NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); }	   // 응답없음
                  else if ( ret == 4 ) { ; }                           // 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 TOFH 5분 자료 전송 끝
            //---------------------------------------------------------------------------------------------------------------------------------------------------

            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 TOFH 30분 자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
            
               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  //printf("CLIENTA:connect to server success\n");
                  sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  ret = sendA_tofh_from_file(sockfd, filename, "HAF", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }                               // FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); }    // ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); }    // NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); }    // 응답없음
                  else if ( ret == 4 ) { ; }                           // 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 TOFH 30분 자료 전송 끝
            //---------------------------------------------------------------------------------------------------------------------------------------------------
         }
         else if ( transmode[cmd.sscode] == 2 )	// transmode ==> 0:30분자료, 1:5분/30분자료, 2:5분자료
         {	//                                                                     *********
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 5분자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            ticks_clientA = time(NULL) + TIMEGAP;	// (KST)
            lt_clientA = localtime(&ticks_clientA);
            printf("CLIENTA:%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_clientA->tm_year + 1900 - 2000, lt_clientA->tm_mon + 1, lt_clientA->tm_mday, lt_clientA->tm_hour, lt_clientA->tm_min, lt_clientA->tm_sec);

            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  //printf("CLIENTA:connect to server success\n");
                  sprintf(filename1, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  printf("CLIENTA:filename1 = %s\n", filename1);
                  ret = sendA_tddh_from_file(sockfd, filename1, "FIV", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }															// FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); }	// ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); }	// NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); }	// 응답없음
                  else if ( ret == 4 ) { ; }													// 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);
                  sprintf(filename1, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  write_12345_file(5, filename1);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
               sprintf(filename1, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
               write_12345_file(5, filename1);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 5분자료 전송 끝 
            //---------------------------------------------------------------------------------------------------------------------------------------------------

            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 TOFH 5분 자료 전송 시작
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            sockfd = socket(AF_INET, SOCK_STREAM, 0);
            if ( sockfd != -1 )
            {
               //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
               setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
               memset(&remote_addr, 0, sizeof(remote_addr));
               remote_addr.sin_family = AF_INET;
               remote_addr.sin_addr.s_addr = inet_addr(ip);
               remote_addr.sin_port = htons(atoi(port));
               //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
            
               if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
               {
                  //printf("CLIENTA:connect to server success\n");
                  sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[cmd.sscode], cmd.mon, cmd.day);
                  ret = sendA_tofh_from_file(sockfd, filename, "FIV", tempSmoke[cmd.sscode]);
                  if ( ret == -1 ) { ; }                               // FILE Error
                  else if ( ret == 1 ) { write(sockfd, eot, 1); }    // ACK수신시
                  else if ( ret == 2 ) { write(sockfd, eot, 1); }    // NAK수신시
                  else if ( ret == 3 ) { write(sockfd, eot, 1); }    // 응답없음
                  else if ( ret == 4 ) { ; }                           // 서버와 연결 끊어짐
                  close(sockfd);
               }
               else
               {
                  printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
                  close(sockfd);
               }
            }
            else
            {
               printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
            }
            //---------------------------------------------------------------------------------------------------------------------------------------------------
            // 일일마감 TOFH 5분 자료 전송 끝
            //---------------------------------------------------------------------------------------------------------------------------------------------------
         }
      }

      //---------------------------------------------------------------------------------------------------------------------------------------------------
      // TTIM 전송 및 PTIM 수신 (특정시간은 사업장코드(숫자 7자리)을 24로 나눈 나머지를 시간으로 한다)
      //---------------------------------------------------------------------------------------------------------------------------------------------------
      if ( cmd.event == 5 )
      {
         printf("CLIENTA:서버시간 조회요청 알림!\n");
         ticks_clientA = time(NULL) + TIMEGAP;	// (KST)
         lt_clientA = localtime(&ticks_clientA);
         printf("CLIENTA:%02d-%02d-%02d %02d:%02d:%02d(KST)\n", lt_clientA->tm_year + 1900 - 2000, lt_clientA->tm_mon + 1, lt_clientA->tm_mday, lt_clientA->tm_hour, lt_clientA->tm_min, lt_clientA->tm_sec);

         sockfd = socket(AF_INET, SOCK_STREAM, 0);
         if ( sockfd != -1 )
         {
            //printf("CLIENTA:create tcp socket success sockfd = %d\n", sockfd);
            setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
            memset(&remote_addr, 0, sizeof(remote_addr));
            remote_addr.sin_family = AF_INET;
            remote_addr.sin_addr.s_addr = inet_addr(ip);
            remote_addr.sin_port = htons(atoi(port));
            //printf("CLIENTA:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

            if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
            {
               ret = sendA_ttim_recv_ptim(sockfd);
               if ( ret == 1 ) { write(sockfd, ack, 1); close(sockfd); }		// PTIM수신시
               else if ( ret == 3 ) { close(sockfd); }											// 응답없음
               else if ( ret == 4 ) { close(sockfd); }											// 서버와 연결 끊어짐
        
               if ( ret == 1 )
               {
                  struct timeval times;
                  time_t         ticks_30make, ticks_3make, ticks_server;
                  struct tm      curtime;
                  int            l, m;

                  memset(temp, 0, sizeof(temp));
                  strncpy(&temp[ 0], "20", 2);												// "20"
                  strncpy(&temp[ 2], &recvA_ptim.servertime[ 0], 2);	// "20YY"
                  temp[ 4] = '-';																			// "20YY-"
                  strncpy(&temp[ 5], &recvA_ptim.servertime[ 2], 2);	// "20YY-MM"
                  temp[ 7] = '-';																			// "20YY-MM-"
                  strncpy(&temp[ 8], &recvA_ptim.servertime[ 4], 2);	// "20YY-MM-DD"
                  temp[10] = ' ';																			// "20YY-MM-DD "
                  strncpy(&temp[11], &recvA_ptim.servertime[ 6], 2);	// "20YY-MM-DD hh"
                  temp[13] = ':';																			// "20YY-MM-DD hh:"
                  strncpy(&temp[14], &recvA_ptim.servertime[ 8], 2);	// "20YY-MM-DD hh:mm"
                  temp[16] = ':';																			// "20YY-MM-DD hh:mm:"
                  strncpy(&temp[17], &recvA_ptim.servertime[10], 2);	// "20YY-MM-DD hh:mm:ss"

                  memset(&time_rcvd, 0, sizeof(time_rcvd));
                  strptime(temp, "%Y-%m-%d %H:%M:%S", &time_rcvd);
                  ticks_rcvd = mktime(&time_rcvd);	// (KST)
                  ticks_make = time(NULL) + TIMEGAP;	// (KST)
                  printf("CLIENTA:tick_rcvd=%ld, ticks_make=%ld\n", ticks_rcvd, ticks_make);

                  times.tv_sec = ticks_rcvd - TIMEGAP;
                  times.tv_usec = 0;
                  settimeofday(&times, NULL);
                  system("hwclock -w --utc");

                  if ( ticks_rcvd > ticks_make )
                  {
                    if(ticks_rcvd - ticks_make >= 259200)     // 시간차가 72시간 이상?
                       ticks_make = ticks_rcvd - 259200;

                    ticks_make -= (ticks_make % 60); // 00초로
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
                        }

                        if(GW_Type >= 0x80)
                           Make_PowerCut_DataN(ticks_make, ticks_server, 0);
                        else
                           Make_PowerCut_Data(ticks_make, ticks_server, 0);

                        ticks_make += 60; // 1분 추가
                        lt_make = localtime(&ticks_make);
                        if ( ticks_make >= ticks_rcvd )
                        {
                           printf("CLIENTA:END:Creat Data5min/data30min:%04d-%02d-%02d %02d:%02d:%02d\n", lt_make->tm_year + 1900, lt_make->tm_mon + 1, lt_make->tm_mday, lt_make->tm_hour, lt_make->tm_min, lt_make->tm_sec);
                           break;
                        }
                     }
                  }
                  else
                  {
                     ticks_make -= (ticks_make % 60); // 00AE·I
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
                  
                        if ( curtime.tm_hour == 0 && curtime.tm_min == 59)
                        {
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
                  
                        if ( (curtime.tm_min % 5) == 4 ) // 4,9,14,19,24,29,34,39,44,49,54,59 ºÐ
                        {
                           for(idx = 0;  idx < MAX_SS;  idx++)
                           {
                              if(strcmp(tempSmoke[idx], "null") == 0)
                                 continue;

                              i = curtime.tm_mon + 1 - 1;
                              j = curtime.tm_mday - 1;
                              k = Calc_0_287(curtime.tm_hour, curtime.tm_min - 4);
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
                  
                              if ( (curtime.tm_min % 30) == 29 )  // 29,59 ºÐ
                              {
                                 i = curtime.tm_mon + 1 - 1;
                                 j = curtime.tm_mday - 1;
                                 k = Calc_0_47(curtime.tm_hour, curtime.tm_min - 29);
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
                           
                        ticks_make -= 60; // 1ºÐ °¨¼O
                        ticks_make -= (ticks_make % 60); // 00AE·I
                        lt_make = localtime(&ticks_make);
                        if ( ticks_make <= ticks_rcvd )
                        {
                           break;
                        }
                     }
                  }                  

                  for(idx = 0;  idx < MAX_SS;  idx++)
                     TransFlag[idx] = 1;

                  TimeCFlag = 0;
               }
            }
            else
            {
               printf("CLIENTA:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
               close(sockfd);
            }
         }
         else
         {
            printf("CLIENTA:create tcp socket failed, errno = %d\n", errno);
         }
      }
   }//while (1)
}

void *tcp_clientB(void *argument)
{
   struct tm  *lt_clientB_start, *lt_clientB_end;
   time_t     ticks_clientB_start, ticks_clientB_end;

   int  p_mon;
   int  p_day;
   int  p_idx;

   struct sockaddr_in  remote_addr;
   int                 sockfd;

   int         opt = 1;
   char        eot[2] = {0x04, 0x00};
   FILE        *fp = NULL;
   char        filename[64] = {0};
   char        temp[64] = {0};

   char        ip[32] = {0};
   char        port[6] = {0};
   char        *lines;

   int         i, j, ret;
   char        recv_cmd;
   int         clientb_fd = 0;
   //fd_set      readfds, temps;

   clientB_cmd_t   cmd;

   /* fifo open */
   if ((clientb_fd = open(CLIENTB_FIFO, O_RDONLY)) < 0)
   {
      printf("Client_B recive fifo for write open error:%d\n", errno);
      exit(1);
   }
   printf("Client_B is running.\n");
   #if 0
   FD_ZERO(&readfds);
   FD_SET(clientb_fd, &readfds);
   #endif

   while (1)
   {
      #if 0
      temps = readfds;
      if (select((clientb_fd + 1), &temps, NULL, NULL, (struct timeval *)NULL) < 0)
      {
         fprintf(stderr, "select error when data is received from C;lient B:%d\n", errno);
         continue;
      }

      if (FD_ISSET(clientb_fd, &temps) == 0)
         continue;
      #endif

      ret = read(clientb_fd, &cmd, sizeof(clientB_cmd_t));
      if(ret < 0 /* add condition */)
         continue;

      RemoveQutation(ServerIP, ip, strlen(ServerIP));
      sprintf(port, "%d", ServerPort);
      //printf("CLIENTB:remote_ip = %s, remote_port = %s\n", ip, port);
      ticks_clientB_end = cmd.tick;

      //-----------------------------------------------------------------------------------------------------------------------------------------------------
      // 일일마감자료(게이트웨이는 30일 이내 전송되지 않은 일일 마감자료는 즉시 전송한다)
      //-----------------------------------------------------------------------------------------------------------------------------------------------------
      // 일일마감자료전송 시작(TDDH) ******************************************************************************************************************************************************************************
      if ( cmd.event == 1 )	// 5분자료전송
      {
         if(strcmp(tempSmoke[cmd.sscode], "null") == 0)
            continue;

         sockfd = socket(AF_INET, SOCK_STREAM, 0);
         if ( sockfd != -1 )
         {
            printf("CLIENTB:create tcp socket success sockfd = %d\n", sockfd);
            setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
            memset(&remote_addr, 0, sizeof(remote_addr));
            remote_addr.sin_family = AF_INET;
            remote_addr.sin_addr.s_addr = inet_addr(ip);
            remote_addr.sin_port = htons(atoi(port));
            printf("CLIENTB:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

            if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
            {
               printf("CLIENTB:connect to server success\n");
               ticks_clientB_start = goback30days(ticks_clientB_end);
               lt_clientB_start = localtime(&ticks_clientB_start);
               while (1)
               {
                  sprintf(filename, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[cmd.sscode], lt_clientB_start->tm_mon + 1, lt_clientB_start->tm_mday);
                  ret = sendB_tddh_from_file(sockfd, filename, "FIV", tempSmoke[cmd.sscode]);
                  if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐

                  ticks_clientB_start += (24 * 60 * 60);	// 24시간 추가
                  lt_clientB_start = localtime(&ticks_clientB_start);
                  if ( ticks_clientB_start > ticks_clientB_end )
                  {
                     //lt_clientB_end = localtime(&ticks_clientB_end);
                     write(sockfd, eot, 1);
                     printf("CLIENTB:disconnect from server sockfd = %d\n", sockfd);
                     break;
                  }
               }//while (1)
               close(sockfd);
            }
            else
            {
               printf("CLIENTB:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
               close(sockfd);
            }
         }
         else
         {
            printf("CLIENTB:create tcp socket failed, errno = %d\n", errno);
         }
      }

      else if ( cmd.event == 2 )	// 30분자료전송
      {
         if(strcmp(tempSmoke[cmd.sscode], "null") == 0)
            continue;

         sockfd = socket(AF_INET, SOCK_STREAM, 0);
         if ( sockfd != -1 )
         {
            printf("CLIENTB:create tcp socket success sockfd = %d\n", sockfd);
            setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
            memset(&remote_addr, 0, sizeof(remote_addr));
            remote_addr.sin_family = AF_INET;
            remote_addr.sin_addr.s_addr = inet_addr(ip);
            remote_addr.sin_port = htons(atoi(port));
            printf("CLIENTB:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

            if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
            {
               printf("CLIENTB:connect to server success\n");
               ticks_clientB_start = goback30days(ticks_clientB_end);
               lt_clientB_start = localtime(&ticks_clientB_start);
               while (1)
               {
                  sprintf(filename, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[cmd.sscode], lt_clientB_start->tm_mon + 1, lt_clientB_start->tm_mday);
                  ret = sendB_tddh_from_file(sockfd, filename, "HAF", tempSmoke[cmd.sscode]);
                  if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐

                  ticks_clientB_start += (24 * 60 * 60);	// 24시간 추가
                  lt_clientB_start = localtime(&ticks_clientB_start);
                  if ( ticks_clientB_start > ticks_clientB_end )
                  {
                     //lt_clientB_end = localtime(&ticks_clientB_end);
                     write(sockfd, eot, 1);
                     printf("CLIENTB:disconnect from server sockfd = %d\n", sockfd);
                     break;
                  }
               }//while (1)
               close(sockfd);
            }
            else
            {
               printf("CLIENTB:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
               close(sockfd);
            }
         }
         else
         {
            printf("CLIENTB:create tcp socket failed, errno = %d\n", errno);
         }
      }
		// 일일마감자료전송 완료(TDDH)

		// 전원단절구간전송 시작(TOFH) ******************************************************************************************************************************************************************************
		else if ( cmd.event == 3 )
		{
         if(strcmp(tempSmoke[cmd.sscode], "null") == 0)
            continue;

			sockfd = socket(AF_INET, SOCK_STREAM, 0);
			if ( sockfd != -1 )
			{
				printf("CLIENTB:create tcp socket success sockfd = %d\n", sockfd);
				setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
				memset(&remote_addr, 0, sizeof(remote_addr));
				remote_addr.sin_family = AF_INET;
				remote_addr.sin_addr.s_addr = inet_addr(ip);
				remote_addr.sin_port = htons(atoi(port));
				printf("CLIENTB:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
       
				if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
				{
					printf("CLIENTB:connect to server success\n");
					ticks_clientB_start = goback72hours(ticks_clientB_end);
					lt_clientB_start = localtime(&ticks_clientB_start);

               while (1)
               {
						sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[cmd.sscode], lt_clientB_start->tm_mon + 1, lt_clientB_start->tm_mday);
						ret = sendB_tofh_from_file(sockfd, filename, "FIV", tempSmoke[cmd.sscode], lt_clientB_start);
                  if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐

						ticks_clientB_start += (24 * 60 * 60);	// 24시간 추가
						lt_clientB_start = localtime(&ticks_clientB_start);
						if ( ticks_clientB_start > ticks_clientB_end )
						{
							write(sockfd, eot, 1);
							printf("CLIENTB:disconnect from server sockfd = %d\n", sockfd);
							break;
						}
					}//while (1)
               TickCFlag = 0;
               close(sockfd);
				}
				else
				{
					printf("CLIENTB:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
					close(sockfd);
				}
			}
			else
			{
				printf("CLIENTB:create tcp socket failed, errno = %d\n", errno);
			}
		}

		else if ( cmd.event == 4 )
		{
         if(strcmp(tempSmoke[cmd.sscode], "null") == 0)
            continue;

			sockfd = socket(AF_INET, SOCK_STREAM, 0);
			if ( sockfd != -1 )
			{
				printf("CLIENTB:create tcp socket success sockfd = %d\n", sockfd);
				setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
				memset(&remote_addr, 0, sizeof(remote_addr));
				remote_addr.sin_family = AF_INET;
				remote_addr.sin_addr.s_addr = inet_addr(ip);
				remote_addr.sin_port = htons(atoi(port));
				printf("CLIENTB:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
       
				if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
				{
					printf("CLIENTB:connect to server success\n");
					ticks_clientB_start = goback72hours(ticks_clientB_end);
					lt_clientB_start = localtime(&ticks_clientB_start);

               while (1)
               {
						sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[cmd.sscode], lt_clientB_start->tm_mon + 1, lt_clientB_start->tm_mday);
						ret = sendB_tofh_from_file(sockfd, filename, "HAF", tempSmoke[cmd.sscode], lt_clientB_start);
                  if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐

						ticks_clientB_start += (24 * 60 * 60);	// 24시간 추가
						lt_clientB_start = localtime(&ticks_clientB_start);
						if ( ticks_clientB_start > ticks_clientB_end )
						{
							write(sockfd, eot, 1);
							printf("CLIENTB:disconnect from server sockfd = %d\n", sockfd);
							break;
						}
					}//while (1)
               TickCFlag = 0;
               close(sockfd);
				}
				else
				{
					printf("CLIENTB:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
					close(sockfd);
				}
			}
			else
			{
				printf("CLIENTB:create tcp socket failed, errno = %d\n", errno);
			}
		}
		// 전원단절구간전송 완료(TOFH)

      //-----------------------------------------------------------------------------------------------------------------------------------------------------
      // 72시간이내의 미전송자료 전송 : 자료상태가 “전원단절”을 제외한 (정상, 점검중, 비정상범위, 통신불량)
      // (단, 미전송 전송시간 설정이 9999가 아닌 경우 ==> 즉 정해진 시간)
      //-----------------------------------------------------------------------------------------------------------------------------------------------------
      // 미전송자료전송 시작(TFDH) ********************************************************************************************************************************************************************************
      else if ( cmd.event == 5 )
      {
         if(strcmp(tempSmoke[cmd.sscode], "null") == 0)
            continue;

         sockfd = socket(AF_INET, SOCK_STREAM, 0);
         if ( sockfd != -1 )
         {
            printf("CLIENTB:create tcp socket success sockfd = %d\n", sockfd);
            setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
            memset(&remote_addr, 0, sizeof(remote_addr));
            remote_addr.sin_family = AF_INET;
            remote_addr.sin_addr.s_addr = inet_addr(ip);
            remote_addr.sin_port = htons(atoi(port));
            printf("CLIENTB:remote_ip = %s, remote_port = %d\n", ip, atoi(port));
       
            if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
            {
               printf("CLIENTB:connect to server success\n");
               ticks_clientB_start = time(NULL) + TIMEGAP;  // (KST)
               ticks_clientB_start = goback72hours(ticks_clientB_start);
               lt_clientB_start = localtime(&ticks_clientB_start);

               while (1)
               {
                  if ( lt_clientB_start->tm_min == 0 || lt_clientB_start->tm_min == 30 )
                  {
                     p_mon = lt_clientB_start->tm_mon + 1 - 1;
                     p_day = lt_clientB_start->tm_mday - 1;
                     p_idx = Calc_0_47(lt_clientB_start->tm_hour, lt_clientB_start->tm_min);
                     sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], p_mon + 1, p_day + 1, p_idx);
                     ret = sendB_tfdh_from_file(sockfd, filename, "HAF", cmd.flag, tempSmoke[cmd.sscode]);
                     if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐
                     //---------------------------------------------------------------------------------------
                     // 5분자료 전송 (선별)전송기준 처리
                     //---------------------------------------------------------------------------------------
                     sprintf(filename, "%s/tnohH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], p_mon + 1, p_day + 1, p_idx);
                     //printf("CLIENTB:filename = %s\n", filename);
                     fp = fopen(filename, "r");
                     if ( fp != NULL )
                     {
                        fclose(fp);
                        //-----------------------------------------------------------------------------------------------------------------------------------------------
                        // TNOH 전송 시작
                        //-----------------------------------------------------------------------------------------------------------------------------------------------
                        //sprintf(filename, "/tnohH/%02d/%02d/%03d.txt", p_mon + 1, p_day + 1, p_idx);
                        //printf("CLIENTB:filename = %s\n", filename);
                        ret = sendB_tnoh_from_file(sockfd, filename, tempSmoke[cmd.sscode]);
                        if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐
                        //-----------------------------------------------------------------------------------------------------------------------------------------------
                        // TNOH 전송 완료
                        //-----------------------------------------------------------------------------------------------------------------------------------------------
                        //-----------------------------------------------------------------------------------------------------------------------------------------------
                        // 5분자료(6개) 전송 시작
                        //-----------------------------------------------------------------------------------------------------------------------------------------------
                        for(i = 0;  i < 6;  i++)
                        {
                           sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], p_mon + 1, p_day + 1, (p_idx * 6) + i);
                           //printf("CLIENTB:filename = %s\n", filename);
                           ret = sendB_tfdh_from_file(sockfd, filename, "FIV", cmd.flag, tempSmoke[cmd.sscode]);
                           if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐
                        }
                        if(i < 6)   break;
                        //-----------------------------------------------------------------------------------------------------------------------------------------------
                        // 5분자료(6개) 전송 완료
                        //-----------------------------------------------------------------------------------------------------------------------------------------------
                     }
                  }

                  ticks_clientB_start += 300;	// 5분 추가
                  lt_clientB_start = localtime(&ticks_clientB_start);
                  ticks_clientB_end = time(NULL) + TIMEGAP;	// (KST)
                  if ( ticks_clientB_start > ticks_clientB_end )
                  {
                     //lt_clientB_end = localtime(&ticks_clientB_end);
                     write(sockfd, eot, 1);
                     printf("CLIENTB:disconnect from server sockfd = %d\n", sockfd);
                     break;
                  }
               }
               close(sockfd);
            }
            else
            {
               printf("CLIENTB:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
               close(sockfd);
            }
         }
         else
         {
            printf("CLIENTB:create tcp socket failed, errno = %d\n", errno);
         }
      }

		else if ( cmd.event == 6 )
		{
         if(strcmp(tempSmoke[cmd.sscode], "null") == 0)
            continue;

			sockfd = socket(AF_INET, SOCK_STREAM, 0);
			if ( sockfd != -1 )
			{
            printf("CLIENTB:create tcp socket success sockfd = %d\n", sockfd);
            setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
            memset(&remote_addr, 0, sizeof(remote_addr));
            remote_addr.sin_family = AF_INET;
            remote_addr.sin_addr.s_addr = inet_addr(ip);
            remote_addr.sin_port = htons(atoi(port));
            printf("CLIENTB:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

            if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
            {
               printf("CLIENTB:connect to server success\n");
               ticks_clientB_start = time(NULL) + TIMEGAP;	// (KST)
               ticks_clientB_start = goback72hours(ticks_clientB_start);
               lt_clientB_start = localtime(&ticks_clientB_start);

               while (1)
               {
                  p_mon = lt_clientB_start->tm_mon + 1 - 1;
                  p_day = lt_clientB_start->tm_mday - 1;
                  p_idx = Calc_0_287(lt_clientB_start->tm_hour, lt_clientB_start->tm_min);
                  sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], p_mon + 1, p_day + 1, p_idx);
                  ret = sendB_tfdh_from_file(sockfd, filename, "FIV", cmd.flag, tempSmoke[cmd.sscode]);
                  if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐

                  if ( lt_clientB_start->tm_min == 0 || lt_clientB_start->tm_min == 30 )
                  {
                     p_mon = lt_clientB_start->tm_mon + 1 - 1;
                     p_day = lt_clientB_start->tm_mday - 1;
                     p_idx = Calc_0_47(lt_clientB_start->tm_hour, lt_clientB_start->tm_min);
                     sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[cmd.sscode], p_mon + 1, p_day + 1, p_idx);
                     ret = sendB_tfdh_from_file(sockfd, filename, "HAF", cmd.flag, tempSmoke[cmd.sscode]);
                     if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐
                  }
            
						ticks_clientB_start += 300;	// 5분 추가
						lt_clientB_start = localtime(&ticks_clientB_start);
						ticks_clientB_end = time(NULL) + TIMEGAP;	// (KST)
						if ( ticks_clientB_start > ticks_clientB_end )
						{
							//lt_clientB_end = localtime(&ticks_clientB_end);
							write(sockfd, eot, 1);
                     printf("CLIENTB:disconnect from server sockfd = %d\n", sockfd);
							break;
						}
					}
               close(sockfd);
				}
				else
				{
					printf("CLIENTB:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
					close(sockfd);
				}
         }
         else
         {
            printf("CLIENTB:create tcp socket failed, errno = %d\n", errno);
         }
      }

      else if ( cmd.event == 7 )
      {
         if(strcmp(tempSmoke[cmd.sscode], "null") == 0)
            continue;

         sockfd = socket(AF_INET, SOCK_STREAM, 0);
         if ( sockfd != -1 )
         {
            printf("CLIENTB:create tcp socket success sockfd = %d\n", sockfd);
            setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
            memset(&remote_addr, 0, sizeof(remote_addr));
            remote_addr.sin_family = AF_INET;
            remote_addr.sin_addr.s_addr = inet_addr(ip);
            remote_addr.sin_port = htons(atoi(port));
            printf("CLIENTB:remote_ip = %s, remote_port = %d\n", ip, atoi(port));

            if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
            {
               printf("CLIENTB:connect to server success\n");
               ticks_clientB_start = time(NULL) + TIMEGAP;	// (KST)
               ticks_clientB_start = goback72hours(ticks_clientB_start);
               lt_clientB_start = localtime(&ticks_clientB_start);

               while (1)
               {
                  p_mon = lt_clientB_start->tm_mon + 1 - 1;
                  p_day = lt_clientB_start->tm_mday - 1;
                  p_idx = Calc_0_287(lt_clientB_start->tm_hour, lt_clientB_start->tm_min);
                  sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[cmd.sscode], p_mon + 1, p_day + 1, p_idx);
                  ret = sendB_tfdh_from_file(sockfd, filename, "FIV", cmd.flag, tempSmoke[cmd.sscode]);
                  if ( ret == 4 ) { break;}              // 서버와 연결 끊어짐

                  ticks_clientB_start += 300;	// 5분 추가
                  lt_clientB_start = localtime(&ticks_clientB_start);
                  ticks_clientB_end = time(NULL) + TIMEGAP;	// (KST)
                  if ( ticks_clientB_start > ticks_clientB_end )
                  {
                     //lt_clientB_end = localtime(&ticks_clientB_end);
                     write(sockfd, eot, 1);
                     printf("CLIENTB:disconnect from server sockfd = %d\n", sockfd);
                     break;
                  }
               }
               close(sockfd);
            }
            else
            {
               printf("CLIENTB:connect to server failed, sockfd = %d, errno = %d\n", sockfd, errno);
               close(sockfd);
            }
         }
         else
         {
            printf("CLIENTB:create tcp socket failed, errno = %d\n", errno);
         }
      }
      // 미전송자료전송 완료(TFDH) ********************************************************************************************************************************************************************************
   }
}

// ----------------------------------------------------------------------------------------
// D15,D14,D13,D12 D11,D10,D09,D08, D07,D06,D05,D04, D03,D02,D01,D00
//  0   0   0   1      === === ===  ===
//  0   0   0   1   0
//  0   0   0   1   0   0   0   0    0   0   0   0    0   0   0   0  : 0x1000 (CH0)
//  0   0   0   1   0   0   0   0    1   0   0   0    0   0   0   0  : 0x1080 (CH1)
//  0   0   0   1   0   0   0   1    0   0   0   0    0   0   0   0  : 0x1100 (CH2)
//  0   0   0   1   0   0   0   1    1   0   0   0    0   0   0   0  : 0x1180 (CH3)
//  0   0   0   1   0   0   1   0    0   0   0   0    0   0   0   0  : 0x1200 (CH4)
//  0   0   0   1   0   0   1   0    1   0   0   0    0   0   0   0  : 0x1280 (CH5)
//  0   0   0   1   0   0   1   1    0   0   0   0    0   0   0   0  : 0x1300 (CH6)
//  0   0   0   1   0   0   1   1    1   0   0   0    0   0   0   0  : 0x1380 (CH7)
//  0   0   0   1   0   1   0   0    0   0   0   0    0   0   0   0  : 0x1400 (CH8)
//  0   0   0   1   0   1   0   0    1   0   0   0    0   0   0   0  : 0x1480 (CH9)
//  0   0   0   1   0   1   0   1    0   0   0   0    0   0   0   0  : 0x1500 (CH10)
//  0   0   0   1   0   1   0   1    1   0   0   0    0   0   0   0  : 0x1580 (CH11)
//  0   0   0   1   0   1   1   0    0   0   0   0    0   0   0   0  : 0x1600 (CH12)
//  0   0   0   1   0   1   1   0    1   0   0   0    0   0   0   0  : 0x1680 (CH13)
//  0   0   0   1   0   1   1   1    0   0   0   0    0   0   0   0  : 0x1700 (CH14)
//  0   0   0   1   0   1   1   1    1   0   0   0    0   0   0   0  : 0x1780 (CH15)
// ----------------------------------------------------------------------------------------
uint16_t Get_Cmd(uint16_t adc_no)
{
	if( adc_no < 16)  return(CmdbyCH[adc_no]);
	return 0x0000;
}

void GetADCValue(void)
{
   int      ch, idx;
   int      adc_sum;
   double   interval, avg_value, base;

   for( ch = 0;  ch < MAX_ADC_CH;  ch++)
   {
      adc_sum = 0;
      for(idx = 0;  idx < MAX_ADC_COUNT;  idx++)
      {
         adc_sum += RealADC_Value[ch][idx];
      }
      avg_value = (double)(adc_sum) / MAX_ADC_COUNT;

      if(ADCCal == 1)
      {
         ADCCalVal[ch] = (int)(avg_value);
         printf("ch[%02d]=0x%04X\n", ch, (int)(avg_value));
      }

      // Adjust ADC value by calibrated value
      if(avg_value < ADCOffset[ch])    avg_value = 0;
      else                             avg_value -= ADCOffset[ch];
      //printf("ch[%02d]=0x%04X -> 0x%04X =>", ch, (adc_sum / MAX_ADC_COUNT), (int)(avg_value));
      
      if(strcmp(AdcInfo[ch].Type, "\"T\"") == 0 || strcmp(AdcInfo[ch].Type, "\"t\"") == 0)
      {
      	 ValidADC[ch] = 1;
         if(avg_value <= 711)          // -200 ~ -100
         {
            base = -2000;
            interval = (double)(711) / (100 * 10);
            interval = (double)(((avg_value - 0) / interval) + base);
         }
         else if(avg_value <= 1337)    // -100 ~ 0
         {
            base = -1000;
            interval = (double)(1337 - 711) / (100 * 10);
            interval = (double)(((avg_value - 711) / interval) + base);
         }
         else if(avg_value <= 1902)    // 0 ~ 100
         {
            base = 0;
            interval = (double)(1902 - 1337) / (100 * 10);
            interval = (double)(((avg_value - 1337) / interval) + base);
         }
         else if(avg_value <= 2415)    // 100 ~ 200
         {
            base = 1000;
            interval = (double)(2415 - 1902) / (100 * 10);
            interval = (double)(((avg_value - 1902) / interval) + base);
         }
         else if(avg_value <= 2882)    // 200 ~ 300
         {
            base = 2000;
            interval = (double)(2882 - 2415) / (100 * 10);
            interval = (double)(((avg_value - 2415) / interval) + base);
         }
         else if(avg_value <= 3308)    // 300 ~ 400
         {
            base = 3000;
            interval = (double)(3308 - 2882) / (100 * 10);
            interval = (double)(((avg_value - 2882) / interval) + base);
         }
         else if(avg_value <= 3698)    // 400 ~ 500
         {
            base = 4000;
            interval = (double)(3698 - 3308) / (100 * 10);
            interval = (double)(((avg_value - 3308) / interval) + base);
         }
         else if(avg_value <= 4055)    // 500 ~ 600
         {
            base = 5000;
            interval = (double)(4055 - 3698) / (100 * 10);
            interval = (double)(((avg_value - 3698) / interval) + base);
         }
         else
         {
            interval = 6000;
            ValidADC[ch] = 0xFF;
         }

         if(interval > 0)     ADC_Value[ch] = (int)(interval + 0.5);
         else                 ADC_Value[ch] = (int)(interval);
         //printf("Temperature = %d.%d\n", (ADC_Value[ch]/10), abs(ADC_Value[ch]%10));
      }
      else if(strcmp(AdcInfo[ch].Type, "\"H\"") == 0 || strcmp(AdcInfo[ch].Type, "\"h\"") == 0)
      {
         interval = (double) (0x1000) / 200;                   // 0 ~ 20 mA (0.1mA Base)
         avg_value = (int)(avg_value / interval + 0.5);
         ValidADC[ch] = 1;
         if(avg_value < 5)													// less than 0.5mA ?
            ValidADC[ch] = 0xFF;
         else if(avg_value < 30)											// less than 4mA ?
            ValidADC[ch] = 0;

         if(avg_value < 40)																		// less than 4mA ?
            avg_value = 40;

         ADC_Value[ch] = (int)((avg_value - 40) * 140 / 160 + 0.5);   // Convert Current to pH (0 ~ 14 : 0.1pH Base)
         //printf("pH = %d.%d\n", (ADC_Value[ch]/10), (ADC_Value[ch]%10));
      }
      else if(strcmp(AdcInfo[ch].Type, "\"D\"") == 0 || strcmp(AdcInfo[ch].Type, "\"d\"") == 0)
      {
         interval = (double) (0x1000) / 200;                   // 0 ~ 20 mA (0.1mA Base)
         avg_value = (int)(avg_value / interval + 0.5);
         ValidADC[ch] = 1;
         if(avg_value < 5)                                     // less than 0.5mA ?
            ValidADC[ch] = 0xFF;
         else if(avg_value < 30)                               // less than 3.9mA ?
            ValidADC[ch] = 0;

         if(avg_value < 40)                                    // less than 4mA ?
            avg_value = 40;

         if(AdcInfo[ch].OptValue == 0) ADC_Value[ch] = 0;
         else                          ADC_Value[ch] = (int)((avg_value - 40) * AdcInfo[ch].OptValue / 16 + 0.5);
         //printf("Pressure = %d.%d\n", (ADC_Value[ch]/10), (ADC_Value[ch]%10));
      }
      else if(strcmp(AdcInfo[ch].Type, "\"null\"") != 0)
      {
         if(ch >= 2 && ch <= 5)
         {
            interval = (double) (0x1000) / 200;                   // 0 ~ 20 mA (0.1mA Base)
            avg_value = (int)(avg_value / interval + 0.5);

            #if 1  // For testing 30 minutes data : Test Case 1
            if(TestMode == 1)
            {
               ticks = time(NULL) + TIMEGAP;   // (KST)
                  lt = localtime(&ticks);
               if(ch == 4)
               {
                  if(lt->tm_min == 0)     strcpy(AdcInfo[4].Status, "\"use\"");

                  if(lt->tm_min >= 7)     avg_value = 100;
                  else                    avg_value = 40;
               }
               else if(ch == 5)
               {
                  if(lt->tm_min >= 20 && lt->tm_min <= 29)  avg_value = 100;
                  else                                      avg_value = 40;
               }
            }
            #endif

            #if 1 // For testing 30 minutes data : Test Case 2
            if(TestMode == 2)
            {
               ticks = time(NULL) + TIMEGAP;   // (KST)
                  lt = localtime(&ticks);
               if(ch == 4)
               {
                  if((lt->tm_hour%3) == 2 && lt->tm_min == 30)       strcpy(AdcInfo[4].Status, "\"use\"");
                  if((lt->tm_hour%3) == 2 && lt->tm_min == 40)       strcpy(AdcInfo[4].Status, "\"chk\"");
                  if((lt->tm_hour%3) == 0 && lt->tm_min == 10)       strcpy(AdcInfo[4].Status, "\"use\"");

                  if((lt->tm_hour%3) == 0 && lt->tm_min >= 12)       avg_value = 100;
                  else if((lt->tm_hour%3) == 1 && lt->tm_min <= 54)  avg_value = 100;
                  else                                               avg_value = 40;
               }
               else if(ch == 5)
               {
                  if((lt->tm_hour%3) == 0 && lt->tm_min >= 30)       avg_value = 100;
                  else                                               avg_value = 40;
               }
            }
            #endif

            #if 0 // For testing 복수 굴뚝 data : Test Case 3
            if(TestMode == 3)
            {
               ticks = time(NULL) + TIMEGAP;   // (KST)
                  lt = localtime(&ticks);

               time_idx = (lt->tm_hour%2) * 2 + (lt->tm_min/30);
               if(time_idx != pre_idx)
                  printf("Change Time Index : %d -> %d\n", pre_idx, time_idx);

               if(time_idx == 3 && pre_idx == 2)
               {
                  strcpy(AdcInfo[ 4].Type,      "\"b\"");
                  strcpy(AdcInfo[ 4].Status,    "\"use\"");
                  strcpy(AdcInfo[ 4].Facility,  "\"E0101\"");
                  strcpy(AdcInfo[ 4].PFacility, "\"F0001\"");
                  strcpy(AdcInfo[ 5].Type,      "\"c\"");
                  strcpy(AdcInfo[ 5].Status,    "\"use\"");
                  strcpy(AdcInfo[ 5].Facility,  "\"E0101\"");
                  strcpy(AdcInfo[ 5].PFacility, "\"F0001\"");

                  strcpy(AdcInfo[18].Type,      "\"A\"");
                  strcpy(AdcInfo[18].Status,    "\"use\"");
                  strcpy(AdcInfo[18].Facility,  "\"F0001\"");
                  strcpy(AdcInfo[18].PFacility, "\"null\"");
                  strcpy(AdcInfo[19].Type,      "\"null\"");
                  strcpy(AdcInfo[19].Status,    "\"null\"");
                  strcpy(AdcInfo[19].Facility,  "\"null\"");
                  strcpy(AdcInfo[19].PFacility, "\"null\"");

                  strcpy(AdcInfo[20].Type,      "\"null\"");
                  strcpy(AdcInfo[20].Status,    "\"null\"");
                  strcpy(AdcInfo[20].Facility,  "\"null\"");
                  strcpy(AdcInfo[20].PFacility, "\"null\"");
                  strcpy(AdcInfo[21].Type,      "\"null\"");
                  strcpy(AdcInfo[21].Status,    "\"null\"");
                  strcpy(AdcInfo[21].Facility,  "\"null\"");
                  strcpy(AdcInfo[21].PFacility, "\"null\"");
                  Clear_TransInfo( );
               }
               else if(time_idx == 1 && pre_idx == 0)
               {
                  strcpy(AdcInfo[ 4].Type,      "\"A\"");
                  strcpy(AdcInfo[ 4].Status,    "\"use\"");
                  strcpy(AdcInfo[ 4].Facility,  "\"E0101\"");
                  strcpy(AdcInfo[ 4].PFacility, "\"F0001\"");
                  strcpy(AdcInfo[ 5].Type,      "\"null\"");
                  strcpy(AdcInfo[ 5].Status,    "\"null\"");
                  strcpy(AdcInfo[ 5].Facility,  "\"null\"");
                  strcpy(AdcInfo[ 5].PFacility, "\"null\"");

                  strcpy(AdcInfo[18].Type,      "\"b\"");
                  strcpy(AdcInfo[18].Status,    "\"use\"");
                  strcpy(AdcInfo[18].Facility,  "\"F0001\"");
                  strcpy(AdcInfo[18].PFacility, "\"null\"");
                  strcpy(AdcInfo[19].Type,      "\"c\"");
                  strcpy(AdcInfo[19].Status,    "\"use\"");
                  strcpy(AdcInfo[19].Facility,  "\"F0001\"");
                  strcpy(AdcInfo[19].PFacility, "\"null\"");

                  strcpy(AdcInfo[20].Type,      "\"b\"");
                  strcpy(AdcInfo[20].Status,    "\"use\"");
                  strcpy(AdcInfo[20].Facility,  "\"P0201\"");
                  strcpy(AdcInfo[20].PFacility, "\"null\"");
                  strcpy(AdcInfo[21].Type,      "\"c\"");
                  strcpy(AdcInfo[21].Status,    "\"use\"");
                  strcpy(AdcInfo[21].Facility,  "\"P0201\"");
                  strcpy(AdcInfo[21].PFacility, "\"null\"");
                  Clear_TransInfo( );
               }
               pre_idx = time_idx;

               if(time_idx == 0)
               {
                  if(idx == 4)
                  {
                     if((lt->tm_min%30) < 10)                           avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 5)
                  {
                     if((lt->tm_min%30) >=  5 && (lt->tm_min%30) < 25)  avg_value = 64;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 18)
                  {
                     if((lt->tm_min%30) < 20)                           avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else
                     avg_value = 40;
               }
               else if(time_idx == 1)
               {
                  avg_value = 40;
               }
               else if(time_idx == 2)
               {
                  if(idx == 4)
                  {
                     if((lt->tm_min%30) >=  5 && (lt->tm_min%30) < 25)  avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 18)
                  {
                     if((lt->tm_min%30) >= 10 && (lt->tm_min%30) < 15)  avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 19)
                  {
                     if((lt->tm_min%30) >= 10 && (lt->tm_min%30) < 20)  avg_value = 64;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 20)
                  {
                     if((lt->tm_min%30) >=  5 && (lt->tm_min%30) < 10)  avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 21)
                  {
                     if((lt->tm_min%30) >= 10 && (lt->tm_min%30) < 15)  avg_value = 64;
                     else                                               avg_value = 40;
                  }
                  else
                     avg_value = 40;
               }
               else
               {
                  if(idx == 4)
                  {
                     if((lt->tm_min%30) >= 15)  avg_value = 72;
                     else                       avg_value = 40;
                  }
                  else if(idx == 18)
                  {
                     if((lt->tm_min%30) >= 15)  avg_value = 72;
                     else                       avg_value = 40;
                  }
                  else
                     avg_value = 40;
               }
            }
            #endif

            if(avg_value < 5)                                     // less than 0.5mA : 통신단절
            {
               ValidADC[ch] = 0xFF;
               ADC_Value[ch] = 0;
            }
            //else if(avg_value < 39)                               // less than 3.0mA : 비정상범위
            else if(avg_value < 30)                               // less than 3.0mA : 비정상범위
            {
               ValidADC[ch] = 0;
               ADC_Value[ch] = (int)((avg_value - 40) * 1000 / 160 + 0.5);   // (0 ~ -130A : 0.1A Base)
            }
            else if(avg_value < 40)                               // 3.9mA ~ 4mA : 정상범위 & 0
            {
               ValidADC[ch] = 1;
               ADC_Value[ch] = 0;
            }
            else
            {
               ValidADC[ch] = 1;
               ADC_Value[ch] = (int)((avg_value - 40) * 1000 / 160 + 0.5);   // 최대값이 600A로 가정 (0 ~ 600A : 0.1A Base)
            }
         }
         else
         {
            ValidADC[ch] = 1;

            #if 0  // For testing 30 minutes data
            ticks = time(NULL) + TIMEGAP;   // (KST)
            lt = localtime(&ticks);
            if(ch == 7)
            {
               if(lt->tm_hour == 15 && lt->tm_min >= 12)       avg_value = 700;
               else if(lt->tm_hour == 16 && lt->tm_min <= 54)  avg_value = 700;
               else                                            avg_value = 0;
            }
            else if(ch == 8)
            {
               if(lt->tm_hour == 15 && lt->tm_min >= 30)       avg_value = 700;
               else                                            avg_value = 0;
            }
            #endif

            if(avg_value < 1)    ADC_Value[ch] = 0;
            else                 ADC_Value[ch] = (int)(((avg_value+1) * (double)AdcInfo[ch].OptValue) / (100.0 * 14) + 0.5);
            if(ADC_Value[ch] < 10)  ADC_Value[ch] = 0;
         }
         //printf("Current = %d.%d\n", (ADC_Value[ch]/10), (ADC_Value[ch]%10));
      }
      else
      {
         ADC_Value[ch] = 0;
         //printf("null\n");
      }
   }
}

void GetADCValueByIndex(int index, uint8_t *rxadcval, uint8_t rxadccnt)
{
   int         ch, idx;
   //static int  time_idx, pre_idx;
   double      interval, avg_value, base;

   for( ch = 0;  ch < rxadccnt;  ch++)
   {
      idx = index * MAX_ADC_CH + ch;
      avg_value = (double)rxadcval[ch*2] + (double)rxadcval[ch*2+1] * 256;

      #ifdef NEW_ADC_SCHEME  // For 4 ~ 20mA Sensors
      if(strcmp(AdcInfo[idx].Type, "\"null\"") != 0)
      {
         interval = (double) (0x1000) / 200;                   // 0 ~ 20 mA (0.1mA Base)
         avg_value = ((double)(avg_value / interval) - 40.0) * 1.02;
         avg_value += 40.0;
         //avg_value = (int)(avg_value / interval + 0.5);

         #if 1  // For testing 30 minutes data : Test Case 1
         if(TestMode == 1)
         {
            ticks = time(NULL) + TIMEGAP;   // (KST)
               lt = localtime(&ticks);
            if(idx == 4)
            {
               if(lt->tm_min == 0)     { strcpy(AdcInfo[idx].Status, "\"use\"");  strcpy(AdcInfoInt[idx].Status, "\"use\""); }
         
               if(lt->tm_min >= 7)     avg_value = 100;
               else                    avg_value = 39;
            }
            else if(idx == 100)
            {
               if(lt->tm_min >= 20 && lt->tm_min <= 29)  avg_value = 100;
               else                                      avg_value = 39;
            }
            else if(idx == 6)
            {
               if(lt->tm_min == 0)     { strcpy(AdcInfo[idx].Status, "\"chk\"");  strcpy(AdcInfoInt[idx].Status, "\"chk\""); }

               if(lt->tm_min >= 30)    avg_value = 100;
               else                    avg_value = 30;
            }
            else if(idx == 7)
            {
               if(lt->tm_min >= 30)    avg_value = 100;
               else                    avg_value = 30;
            }
         }
         #endif

         #if 1 // For testing 30 minutes data : Test Case 2
         if(TestMode == 2)
         {
            ticks = time(NULL) + TIMEGAP;   // (KST)
               lt = localtime(&ticks);
            if(idx == 4)
            {
               if((lt->tm_hour%3) == 2 && lt->tm_min == 30) { strcpy(AdcInfo[idx].Status, "\"use\"");  strcpy(AdcInfoInt[idx].Status, "\"use\""); }
               if((lt->tm_hour%3) == 2 && lt->tm_min == 40) { strcpy(AdcInfo[idx].Status, "\"chk\"");  strcpy(AdcInfoInt[idx].Status, "\"chk\""); }
               if((lt->tm_hour%3) == 0 && lt->tm_min == 10) { strcpy(AdcInfo[idx].Status, "\"use\"");  strcpy(AdcInfoInt[idx].Status, "\"use\""); }
         
               if((lt->tm_hour%3) == 0 && lt->tm_min >= 12)       avg_value = 100;
               else if((lt->tm_hour%3) == 1 && lt->tm_min <= 54)  avg_value = 100;
               else                                               avg_value = 39;
            }
            else if(idx == 100)
            {
               if((lt->tm_hour%3) == 0 && lt->tm_min >= 30)       avg_value = 100;
               else                                               avg_value = 39;
            }
         }
         #endif

         ValidADC[idx] = 1;
         if(avg_value < 5)                                     // less than 0.5mA ?
            ValidADC[idx] = 0xFF;
         else if(avg_value < 30)                               // less than 3.9mA ?
            ValidADC[idx] = 0;

         if(strcmp(AdcInfo[idx].Type, "\"H\"") == 0 || strcmp(AdcInfo[idx].Type, "\"h\"") == 0 ||
            strcmp(AdcInfo[idx].Type, "\"D\"") == 0 || strcmp(AdcInfo[idx].Type, "\"d\"") == 0)
         {
            if(avg_value < 39)                                    // less than 4mA ?
               avg_value = 39;
         }

         //printf("Pressure = %6.2f\n", avg_value);
         if(avg_value >= 38.65 && avg_value <= 39.35)
            avg_value = 39;

         if(AdcInfo[idx].OptValue == 0) ADC_Value[idx] = 0;
         else                           ADC_Value[idx] = (int)(((avg_value - 39) * AdcInfo[idx].OptValue * 10 / 160  + AdcInfoInt[idx].Min) * 1.00 + 0.5);

         if(ADC_Value[idx] >= -1 && ADC_Value[idx] <= 1)
            ADC_Value[idx] = 0;
         //printf("Pressure = %d.%d\n", (ADC_Value[idx]/10), (ADC_Value[idx]%10));
      }
      else
      {
         ValidADC[idx] = 1;
      
         if(avg_value < 1)    ADC_Value[idx] = 0;
         else                 ADC_Value[idx] = (int)((((avg_value+1) * (double)AdcInfo[idx].OptValue) / (100.0 * 14) + AdcInfoInt[idx].Min) * 1.00 + 0.5);
         if(ADC_Value[idx] < 10)  ADC_Value[idx] = 0;
      }
      //printf("Current = %d.%d\n", (ADC_Value[idx]/10), (ADC_Value[idx]%10));

      #else  // For 4 ~ 20mA Sensors

      if(strcmp(AdcInfo[idx].Type, "\"T\"") == 0 || strcmp(AdcInfo[idx].Type, "\"t\"") == 0)
      {
      	 ValidADC[idx] = 1;
         if(avg_value <= 657)          // -200 ~ -100
         {
            base = -2000;
            interval = (double)(657) / (100 * 10);
            interval = (double)(((avg_value - 0) / interval) + base);
         }
         else if(avg_value <= 1255)    // -100 ~ 0
         {
            base = -1000;
            interval = (double)(1255 - 657) / (100 * 10);
            interval = (double)(((avg_value - 657) / interval) + base);
         }
         else if(avg_value <= 1808)    // 0 ~ 100
         {
            base = 0;
            interval = (double)(1808 - 1255) / (100 * 10);
            interval = (double)(((avg_value - 1255) / interval) + base);
         }
         else if(avg_value <= 2323)    // 100 ~ 200
         {
            base = 1000;
            interval = (double)(2323 - 1808) / (100 * 10);
            interval = (double)(((avg_value - 1808) / interval) + base);
         }
         else if(avg_value <= 2803)    // 200 ~ 300
         {
            base = 2000;
            interval = (double)(2803 - 2323) / (100 * 10);
            interval = (double)(((avg_value - 2323) / interval) + base);
         }
         else if(avg_value <= 3251)    // 300 ~ 400
         {
            base = 3000;
            interval = (double)(3251 - 2803) / (100 * 10);
            interval = (double)(((avg_value - 2803) / interval) + base);
         }
         else if(avg_value <= 3668)    // 400 ~ 500
         {
            base = 4000;
            interval = (double)(3668 - 3251) / (100 * 10);
            interval = (double)(((avg_value - 3251) / interval) + base);
         }
         else if(avg_value <= 4058)    // 500 ~ 600
         {
            base = 5000;
            interval = (double)(4058 - 3668) / (100 * 10);
            interval = (double)(((avg_value - 3668) / interval) + base);
         }
         else
         {
            interval = 6000;
            ValidADC[idx] = 0xFF;
         }

         if(interval > 0)     ADC_Value[idx] = (int)(interval + 0.5);
         else                 ADC_Value[idx] = (int)(interval);
         //printf("Temperature = %d.%d\n", (ADC_Value[idx]/10), abs(ADC_Value[idx]%10));
      }
      else if(strcmp(AdcInfo[idx].Type, "\"H\"") == 0 || strcmp(AdcInfo[idx].Type, "\"h\"") == 0)
      {
         interval = (double) (0x1000) / 200;                   // 0 ~ 20 mA (0.1mA Base)
         avg_value = (int)(avg_value / interval + 0.5);
         ValidADC[idx] = 1;
         if(avg_value < 5)													// less than 0.5mA ?
            ValidADC[idx] = 0xFF;
         else if(avg_value < 30)											// less than 4mA ?
            ValidADC[idx] = 0;

         if(avg_value < 40)																		// less than 4mA ?
            avg_value = 40;

         ADC_Value[idx] = (int)((avg_value - 40) * 140 / 160 + 0.5);   // Convert Current to pH (0 ~ 14 : 0.1pH Base)
         //printf("pH = %d.%d\n", (ADC_Value[idx]/10), (ADC_Value[idx]%10));
      }
      else if(strcmp(AdcInfo[idx].Type, "\"D\"") == 0 || strcmp(AdcInfo[idx].Type, "\"d\"") == 0)
      {
         interval = (double) (0x1000) / 200;                   // 0 ~ 20 mA (0.1mA Base)
         avg_value = (int)(avg_value / interval + 0.5);
         ValidADC[idx] = 1;
         if(avg_value < 5)                                     // less than 0.5mA ?
            ValidADC[idx] = 0xFF;
         else if(avg_value < 30)                               // less than 3.9mA ?
            ValidADC[idx] = 0;

         if(avg_value < 40)                                    // less than 4mA ?
            avg_value = 40;

         if(AdcInfo[idx].OptValue == 0) ADC_Value[idx] = 0;
         else                           ADC_Value[idx] = (int)((avg_value - 40) * AdcInfo[idx].OptValue / 16 + 0.5);
         //printf("Pressure = %d.%d\n", (ADC_Value[idx]/10), (ADC_Value[idx]%10));
      }
      else if(strcmp(AdcInfo[idx].Type, "\"null\"") != 0)
      {
         if((idx%MAX_SUB_CH) >= 2 && (idx%MAX_SUB_CH) <= 5)
         {
            interval = (double) (0x1000) / 200;                   // 0 ~ 20 mA (0.1mA Base)
            avg_value = (int)(avg_value / interval + 0.5);

            #if 1  // For testing 30 minutes data : Test Case 1
            if(TestMode == 1)
            {
               ticks = time(NULL) + TIMEGAP;   // (KST)
                  lt = localtime(&ticks);
               if((idx%MAX_SUB_CH) == 4)
               {
                  if(lt->tm_min == 0)     { strcpy(AdcInfo[idx].Status, "\"use\"");  strcpy(AdcInfoInt[idx].Status, "\"use\""); }

                  if(lt->tm_min >= 7)     avg_value = 100;
                  else                    avg_value = 39;
               }
               else if((idx%MAX_SUB_CH) == 5)
               {
                  if(lt->tm_min >= 20 && lt->tm_min <= 29)  avg_value = 100;
                  else                                      avg_value = 39;
               }
            }
            #endif

            #if 1 // For testing 30 minutes data : Test Case 2
            if(TestMode == 2)
            {
               ticks = time(NULL) + TIMEGAP;   // (KST)
                  lt = localtime(&ticks);
               if((idx%MAX_SUB_CH) == 4)
               {
                  if((lt->tm_hour%3) == 2 && lt->tm_min == 30) { strcpy(AdcInfo[idx].Status, "\"use\"");  strcpy(AdcInfoInt[idx].Status, "\"use\""); }
                  if((lt->tm_hour%3) == 2 && lt->tm_min == 40) { strcpy(AdcInfo[idx].Status, "\"chk\"");  strcpy(AdcInfoInt[idx].Status, "\"chk\""); }
                  if((lt->tm_hour%3) == 0 && lt->tm_min == 10) { strcpy(AdcInfo[idx].Status, "\"use\"");  strcpy(AdcInfoInt[idx].Status, "\"use\""); }

                  if((lt->tm_hour%3) == 0 && lt->tm_min >= 12)       avg_value = 100;
                  else if((lt->tm_hour%3) == 1 && lt->tm_min <= 54)  avg_value = 100;
                  else                                               avg_value = 39;
               }
               else if((idx%MAX_SUB_CH) == 5)
               {
                  if((lt->tm_hour%3) == 0 && lt->tm_min >= 30)       avg_value = 100;
                  else                                               avg_value = 39;
               }
            }
            #endif

            #if 0 // For testing 복수 굴뚝 data : Test Case 3
            if(TestMode == 3)
            {
               ticks = time(NULL) + TIMEGAP;   // (KST)
                  lt = localtime(&ticks);

               time_idx = (lt->tm_hour%2) * 2 + (lt->tm_min/30);
               if(time_idx != pre_idx)
                  printf("Change Time Index : %d -> %d\n", pre_idx, time_idx);

               if(time_idx == 3 && pre_idx == 2)
               {
                  strcpy(AdcInfo[ 4].Type,      "\"b\"");
                  strcpy(AdcInfo[ 4].Status,    "\"use\"");
                  strcpy(AdcInfo[ 4].Facility,  "\"E0101\"");
                  strcpy(AdcInfo[ 4].PFacility, "\"F0001\"");
                  strcpy(AdcInfo[ 5].Type,      "\"c\"");
                  strcpy(AdcInfo[ 5].Status,    "\"use\"");
                  strcpy(AdcInfo[ 5].Facility,  "\"E0101\"");
                  strcpy(AdcInfo[ 5].PFacility, "\"F0001\"");

                  strcpy(AdcInfo[18].Type,      "\"A\"");
                  strcpy(AdcInfo[18].Status,    "\"use\"");
                  strcpy(AdcInfo[18].Facility,  "\"F0001\"");
                  strcpy(AdcInfo[18].PFacility, "\"null\"");
                  strcpy(AdcInfo[19].Type,      "\"null\"");
                  strcpy(AdcInfo[19].Status,    "\"null\"");
                  strcpy(AdcInfo[19].Facility,  "\"null\"");
                  strcpy(AdcInfo[19].PFacility, "\"null\"");

                  strcpy(AdcInfo[20].Type,      "\"null\"");
                  strcpy(AdcInfo[20].Status,    "\"null\"");
                  strcpy(AdcInfo[20].Facility,  "\"null\"");
                  strcpy(AdcInfo[20].PFacility, "\"null\"");
                  strcpy(AdcInfo[21].Type,      "\"null\"");
                  strcpy(AdcInfo[21].Status,    "\"null\"");
                  strcpy(AdcInfo[21].Facility,  "\"null\"");
                  strcpy(AdcInfo[21].PFacility, "\"null\"");
                  Clear_TransInfo( );
               }
               else if(time_idx == 1 && pre_idx == 0)
               {
                  strcpy(AdcInfo[ 4].Type,      "\"A\"");
                  strcpy(AdcInfo[ 4].Status,    "\"use\"");
                  strcpy(AdcInfo[ 4].Facility,  "\"E0101\"");
                  strcpy(AdcInfo[ 4].PFacility, "\"F0001\"");
                  strcpy(AdcInfo[ 5].Type,      "\"null\"");
                  strcpy(AdcInfo[ 5].Status,    "\"null\"");
                  strcpy(AdcInfo[ 5].Facility,  "\"null\"");
                  strcpy(AdcInfo[ 5].PFacility, "\"null\"");

                  strcpy(AdcInfo[18].Type,      "\"b\"");
                  strcpy(AdcInfo[18].Status,    "\"use\"");
                  strcpy(AdcInfo[18].Facility,  "\"F0001\"");
                  strcpy(AdcInfo[18].PFacility, "\"null\"");
                  strcpy(AdcInfo[19].Type,      "\"c\"");
                  strcpy(AdcInfo[19].Status,    "\"use\"");
                  strcpy(AdcInfo[19].Facility,  "\"F0001\"");
                  strcpy(AdcInfo[19].PFacility, "\"null\"");

                  strcpy(AdcInfo[20].Type,      "\"b\"");
                  strcpy(AdcInfo[20].Status,    "\"use\"");
                  strcpy(AdcInfo[20].Facility,  "\"P0201\"");
                  strcpy(AdcInfo[20].PFacility, "\"null\"");
                  strcpy(AdcInfo[21].Type,      "\"c\"");
                  strcpy(AdcInfo[21].Status,    "\"use\"");
                  strcpy(AdcInfo[21].Facility,  "\"P0201\"");
                  strcpy(AdcInfo[21].PFacility, "\"null\"");
                  Clear_TransInfo( );
               }
               pre_idx = time_idx;

               if(time_idx == 0)
               {
                  if(idx == 4)
                  {
                     if((lt->tm_min%30) < 10)                           avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 5)
                  {
                     if((lt->tm_min%30) >=  5 && (lt->tm_min%30) < 25)  avg_value = 64;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 18)
                  {
                     if((lt->tm_min%30) < 20)                           avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else
                     avg_value = 40;
               }
               else if(time_idx == 1)
               {
                  avg_value = 40;
               }
               else if(time_idx == 2)
               {
                  if(idx == 4)
                  {
                     if((lt->tm_min%30) >=  5 && (lt->tm_min%30) < 25)  avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 18)
                  {
                     if((lt->tm_min%30) >= 10 && (lt->tm_min%30) < 15)  avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 19)
                  {
                     if((lt->tm_min%30) >= 10 && (lt->tm_min%30) < 20)  avg_value = 64;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 20)
                  {
                     if((lt->tm_min%30) >=  5 && (lt->tm_min%30) < 10)  avg_value = 72;
                     else                                               avg_value = 40;
                  }
                  else if(idx == 21)
                  {
                     if((lt->tm_min%30) >= 10 && (lt->tm_min%30) < 15)  avg_value = 64;
                     else                                               avg_value = 40;
                  }
                  else
                     avg_value = 40;
               }
               else
               {
                  if(idx == 4)
                  {
                     if((lt->tm_min%30) >= 15)  avg_value = 72;
                     else                       avg_value = 40;
                  }
                  else if(idx == 18)
                  {
                     if((lt->tm_min%30) >= 15)  avg_value = 72;
                     else                       avg_value = 40;
                  }
                  else
                     avg_value = 40;
               }
            }
            #endif

            #if 1 // For testing 복수 굴뚝 data : Test Case 4
            if(TestMode == 4)
            {
               ticks = time(NULL) + TIMEGAP;   // (KST)
                  lt = localtime(&ticks);
               if(idx == 4)
               {
                  if(lt->tm_min >= 5 && lt->tm_min < 25)    avg_value = 72;
                  else                                      avg_value = 40;
               }
               else if(idx == 18)
               {
                  if(lt->tm_min >= 10 && lt->tm_min < 15)   avg_value = 72;
                  else                                      avg_value = 40;
               }
               else if(idx == 19)
               {
                  if(lt->tm_min >= 10 && lt->tm_min < 20)   avg_value = 64;
                  else                                      avg_value = 40;
               }
            }
            #endif

            if(avg_value < 5)                                     // less than 0.5mA : 통신단절
            {
               ValidADC[idx] = 0xFF;
               ADC_Value[idx] = 0;
            }
            //else if(avg_value < 39)                               // less than 3.0mA : 비정상범위
            else if(avg_value < 30)                               // less than 3.0mA : 비정상범위
            {
               ValidADC[idx] = 0;
               ADC_Value[idx] = (int)((avg_value - 40) * 1000 / 160 + 0.5);   // (0 ~ -130A : 0.1A Base)
            }
            else if(avg_value < 40)                               // 3.9mA ~ 4mA : 정상범위 & 0
            {
               ValidADC[idx] = 1;
               ADC_Value[idx] = 0;
            }
            else
            {
               ValidADC[idx] = 1;
               ADC_Value[idx] = (int)((avg_value - 40) * 1000 / 160 + 0.5);   // 최대값이 600A로 가정 (0 ~ 600A : 0.1A Base)
            }
         }
         else
         {
            ValidADC[idx] = 1;

            if(avg_value < 1)    ADC_Value[idx] = 0;
            else                 ADC_Value[idx] = (int)(((avg_value+1) * (double)AdcInfo[idx].OptValue) / (100.0 * 14) + 0.5);
            if(ADC_Value[idx] < 10)  ADC_Value[idx] = 0;
         }
         //printf("Current = %d.%d\n", (ADC_Value[idx]/10), (ADC_Value[idx]%10));
      }
      else
      {
         ADC_Value[idx] = 0;
         //printf("null\n");
      }
      #endif  // For 4 ~ 20mA Sensors
   }
}

uint8_t  GetMsgIndex(char *msgheader)
{
   int  i, msgret = 0xFF;

   for(i = 0;  i < MAX_ID;  i++)
   {
      if(strcmp(msgheader, HeaderString[i]) == 0)
      {
         msgret = i;
      }
   }

   return msgret;
}

uint8_t  GetESPType(char *msgvalue)
{
   int  i, msgret = 0xFF;

   for(i = 0;  i < MAX_ESP_REQ;  i++)
   {
      if(strcmp(msgvalue, ESPReqString[i]) == 0)
      {
         msgret = i;
      }
   }

   return msgret;
}

uint8_t  GetUartType(char *msgvalue)
{
   int  i, msgret = 0xFF;

   for(i = 0;  i < MAX_UART_TYPE;  i++)
   {
      if(strcmp(msgvalue, UARTTypeString[i]) == 0)
      {
         msgret = i;
      }
   }

   return msgret;
}

uint8_t  GetParseValue(char *msgvalue)
{
   char  *rxtok;

   memset((uint8_t *)&RxParseVal, 0x00, sizeof(ParseValue));
   rxtok = strtok(msgvalue, ".");
   while (rxtok != NULL)
   {
      int      i, idx;
      char     temp[10];

      idx = 0;
      memset(temp, 0x00, 10);
      for(i = 0;  i < strlen(rxtok);  i++)
      {
         if(isdigit((uint8_t)rxtok[i]))   temp[idx++] = rxtok[i];
      }

      if(idx > 0)
      {
         RxParseVal.Value[RxParseVal.Count++] = atoi(temp);
      }

      rxtok = strtok(NULL, ".");
   }
   return RxParseVal.Count;
}

void UartParse1(void)
{
   int   i, array1 = 0, array2 = 0, array3 = 0;
   char  *rxtok, *rxstr1;

   // Change ',' in the array to ';' for easy parsing;
   for(i = 0;  i < RxBuff1Cnt;  i++)
   {
      if(RxBuff1[i] == '[')      array1 = 1;
      else if(RxBuff1[i] == ']') array1 = 0;

      if(RxBuff1[i] == '{')      array2 = 1;
      else if(RxBuff1[i] == '}') array2 = 0;

      if(array2 == 0)
      {
         if(RxBuff1[i] == '\"' && array3 == 0)        array3 = 1;
         else if(RxBuff1[i] == '\"' && array3 == 1)   array3 = 0;
      }

      if(array1 == 1 && RxBuff1[i] == ',')  RxBuff1[i] = '.';
      if(array2 == 1 && RxBuff1[i] == ':')  RxBuff1[i] = ';';
      if(array3 == 1 && RxBuff1[i] == ':')  RxBuff1[i] = ';';
   }

   printf("Length=%d, String=%s\n", strlen(RxBuff1), RxBuff1);
   memset((char *)&RxParseBuff, 0x00, sizeof(ParseMsg));
   rxtok = strtok_r(RxBuff1, ",", &rxstr1);
   while (rxtok != NULL)
   {
      char  *rxstr2 = NULL;
      char  *subtok = strtok_r(rxtok, ":", &rxstr2);

      strcpy(RxParseBuff.Header[RxParseBuff.Count], subtok);
      subtok = strtok_r(NULL, ":", &rxstr2);
      strcpy(RxParseBuff.Value [RxParseBuff.Count], subtok);
      RxParseBuff.Count++;

      rxtok = strtok_r(NULL, ",", &rxstr1);
   }

   printf("---------------------------------------------------\r\n");
   for(i = 0;  i < RxParseBuff.Count;  i++)
   {
      printf("Parse Data=%s, Value=%s\r\n", RxParseBuff.Header[i], RxParseBuff.Value[i]);
   }
   RxBuff1Cnt = 0;
   memset(RxBuff1, 0x00, BUFSIZE);
}

void SaveAdcFile(int adc_no)
{
	FILE	*fp = NULL;
	char	temp[64] = {0};
	
	sprintf(temp, "/setup/adc%d.txt", adc_no);
	fp = fopen(temp, "w");
	if ( fp == NULL ) return;
   fprintf(fp, "%s;%s;%s;%s;%s;%0.1f;%0.1f;%0.1f;%d\n", AdcInfo[adc_no].Type, AdcInfo[adc_no].Status, AdcInfo[adc_no].Facility, AdcInfo[adc_no].PFacility, AdcInfo[adc_no].Option, 
           (double)AdcInfo[adc_no].Min/10, (double)AdcInfo[adc_no].Ref/10, (double)AdcInfo[adc_no].Max/10, AdcInfo[adc_no].OptValue);
	fclose(fp);
   Clear_TransInfo( );
}

void EvaluateRxData(void)
{
	 struct tm *lt_eval;
	 struct tm time_eval;
	 time_t	ticks_eval;
	 FILE	*fp = NULL;

   int         i, j;
   char			filename[64] = {0};
   char			temp[64] = {0};
   char			buff[16] = {0};
   int         prev_state[MAX_CH];

   for(i = 0;  i < MAX_CH;  i++)
   {
      if(strcmp(AdcInfo[i].Type, "\"null\"") == 0) prev_state[i] = 0;
      else                                         prev_state[i] = 1;
   }


   CheckPwd = 1;
   for(i = 0;  i < RxParseBuff.Count;  i++)
   {
      int   msgindex;

      msgindex = GetMsgIndex(RxParseBuff.Header[i]);
      //printf("EvaluateRxData:msgindex = %d\n", msgindex);
      if(msgindex < MAX_ID)
      {
         switch(msgindex)
         {
            case PASSWORD_ID:
            {
               int      idx, digit;
               char     temp1[20], temp2[20];

               memset((uint8_t *)&temp1, 0x00, 20);
               memset((uint8_t *)&temp2, 0x00, 20);
               idx = 0;
               for(j = 0;  j < strlen(PassWD);  j++)
               {
                  digit = PassWD[j];
                  if(isdigit((uint8_t)digit))   temp1[idx++] = digit;
               }

               idx = 0;
               for(j = 0;  j < strlen(RxParseBuff.Value[i]);  j++)
               {
                  digit = RxParseBuff.Value[i][j];
                  if(isdigit((uint8_t)digit))   temp2[idx++] = digit;
               }

               if(strcmp(temp1, temp2) != 0)    CheckPwd = 0;
               //printf("Check Password=%d\n", CheckPwd);
               break;
            }

            default:
               break;
         }
      }
   }

   TypeID = 0;
   SubBDID = 0;
   PwdFlag = 0;
   for(i = 0;  i < RxParseBuff.Count;  i++)
   {
      int  msgindex, typeindex;

      msgindex = GetMsgIndex(RxParseBuff.Header[i]);
      //printf("EvaluateRxData:msgindex = %d\n", msgindex);
      if(msgindex < MAX_ID)
      {
         switch(msgindex)
         {
            case CMD_ID:
               if(strcmp(RxParseBuff.Value[i], "\"r\"") == 0)        ComType = 0;
               else if(strcmp(RxParseBuff.Value[i], "\"w\"") == 0)   ComType = 1;
               //printf("Req. ComType=%d\n", ComType);
               break;

            case TYPE_ID:
               typeindex = GetESPType(RxParseBuff.Value[i]);
               if(typeindex < MAX_ESP_REQ)
                  TypeID = typeindex;
               break;

            case S_BOARD_ID:
               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  memset((uint8_t *)&temp, 0x00, MAXPARSEMSG);
                  RemoveQutation(RxParseBuff.Value[i], temp, strlen(RxParseBuff.Value[i]));
                  SubBDID = atoi(temp);

                  //if(SubBDID >= MAX_SS)   
                  //{
                  //   PwdFlag = 1;
                  //   CheckPwd = 0;
                  //}
               }
               break;

            case DATETIME_ID:
            {
               int      j, idx, digit;
               char     temp[MAXPARSEMSG];
            
               if(ComType != 1 || CheckPwd == 0)  break;

               memset((uint8_t *)&temp, 0x00, MAXPARSEMSG);
               idx = 0;
               for(j = 0;  j < strlen(RxParseBuff.Value[i]);  j++)
               {
                  digit = RxParseBuff.Value[i][j];
                  if(isdigit((uint8_t)digit))   temp[idx++] = digit;
               }

               if(idx < 12)
                  break;

               if (idx == 12 || idx == 13)
               {
                  struct timeval times;

                  YearDateTime[0] = ((temp[ 0] - '0') * 10) + (temp[ 1] - '0');
                  YearDateTime[1] = ((temp[ 2] - '0') * 10) + (temp[ 3] - '0');
                  YearDateTime[2] = ((temp[ 4] - '0') * 10) + (temp[ 5] - '0');
                  YearDateTime[3] = ((temp[ 6] - '0') * 10) + (temp[ 7] - '0');
                  YearDateTime[4] = ((temp[ 8] - '0') * 10) + (temp[ 9] - '0');
                  YearDateTime[5] = ((temp[10] - '0') * 10) + (temp[11] - '0');
                  //sprintf(temp, "date -s \"%02d%02d-%02d-%02d %02d:%02d:00\"", YearDateTime[0], YearDateTime[1], YearDateTime[2], YearDateTime[3], YearDateTime[4], YearDateTime[5]);
                  //system(temp);
                  //system("hwclock -w");
                  sprintf(temp, "%02d%02d-%02d-%02d %02d:%02d:00", YearDateTime[0], YearDateTime[1], YearDateTime[2], YearDateTime[3], YearDateTime[4], YearDateTime[5]);
                  memset(&time_eval, 0, sizeof(time_eval));
                  strptime(temp, "%Y-%m-%d %H:%M:%S", &time_eval);
                  ticks_eval = mktime(&time_eval);	// (KST)
                  ticks_eval -= TIMEGAP;							// (UTC)
                  //lt_eval = localtime(&ticks_eval);	// (UTC)
                  //sprintf(temp, "date -s \"%04d-%02d-%02d %02d:%02d:%02d\"", lt_eval->tm_year + 1900, lt_eval->tm_mon + 1, lt_eval->tm_mday, lt_eval->tm_hour, lt_eval->tm_min, lt_eval->tm_sec);
                  //printf("Date Time = %s\n", temp);
                  //system(temp);
                  //system("hwclock -w");
                  times.tv_sec = ticks_eval;
                  times.tv_usec = 0;
                  settimeofday(&times, NULL);
                  system("hwclock -w --utc");
               }
               else
               {
                  struct timeval times;

                  YearDateTime[0] = ((temp[ 0] - '0') * 10) + (temp[ 1] - '0');
                  YearDateTime[1] = ((temp[ 2] - '0') * 10) + (temp[ 3] - '0');
                  YearDateTime[2] = ((temp[ 4] - '0') * 10) + (temp[ 5] - '0');
                  YearDateTime[3] = ((temp[ 6] - '0') * 10) + (temp[ 7] - '0');
                  YearDateTime[4] = ((temp[ 8] - '0') * 10) + (temp[ 9] - '0');
                  YearDateTime[5] = ((temp[10] - '0') * 10) + (temp[11] - '0');
                  YearDateTime[6] = ((temp[12] - '0') * 10) + (temp[13] - '0');
                  //sprintf(temp, "date -s \"%02d%02d-%02d-%02d %02d:%02d:%02d\"", YearDateTime[0], YearDateTime[1], YearDateTime[2], YearDateTime[3], YearDateTime[4], YearDateTime[5], YearDateTime[6]);
                  //system(temp);
                  //system("hwclock -w");
                  sprintf(temp, "%02d%02d-%02d-%02d %02d:%02d:%02d", YearDateTime[0], YearDateTime[1], YearDateTime[2], YearDateTime[3], YearDateTime[4], YearDateTime[5], YearDateTime[6]);
                  memset(&time_eval, 0, sizeof(time_eval));
                  strptime(temp, "%Y-%m-%d %H:%M:%S", &time_eval);
                  ticks_eval = mktime(&time_eval);	// (KST)
                  ticks_eval -= TIMEGAP;							// (UTC)
                  //lt_eval = localtime(&ticks_eval);	// (UTC)
                  //sprintf(temp, "date -s \"%04d-%02d-%02d %02d:%02d:%02d\"", lt_eval->tm_year + 1900, lt_eval->tm_mon + 1, lt_eval->tm_mday, lt_eval->tm_hour, lt_eval->tm_min, lt_eval->tm_sec);
                  //printf("Date Time = %s\n", temp);
                  //system(temp);
                  //system("hwclock -w");
                  times.tv_sec = ticks_eval;
                  times.tv_usec = 0;
                  settimeofday(&times, NULL);
                  system("hwclock -w --utc");
               }

               {
                  time_t      ticks_rcvd, ticks_server, ticks_make, ticks_30make;
                  struct tm   *lt_server, *lt_make, *lt_rcvd;
                  struct tm   curtime;
                  int         ch, k, l, m, idx, ret;

                  ticks_rcvd = ticks_eval;
                  ticks_make = time(NULL) + TIMEGAP; // (KST)
                  printf("tick_rcvd=%ld, ticks_make=%ld\n", ticks_rcvd, ticks_make);
               
                  if(ticks_rcvd - ticks_make >= 259200)     // 시간차가 72시간 이상?
                     ticks_make = ticks_rcvd - 259200;

                  if ( ticks_rcvd > ticks_make )
                  {
                    ticks_make -= (ticks_make % 60); // 00초로
                    ticks_30make = ticks_make;
                    lt_make = localtime(&ticks_make);
                    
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
                        }

                        if(GW_Type >= 0x80)
                           Make_PowerCut_DataN(ticks_make, ticks_30make, 0);
                        else
                           Make_PowerCut_Data(ticks_make, ticks_30make, 0);

                        ticks_make += 60; // 1분 추가
                        lt_make = localtime(&ticks_make);
                        if ( ticks_make >= ticks_rcvd )
                        {
                           printf("MAIN:END:Creat Data5min/data30min:%04d-%02d-%02d %02d:%02d:%02d\n", lt_make->tm_year + 1900, lt_make->tm_mon + 1, lt_make->tm_mday, lt_make->tm_hour, lt_make->tm_min, lt_make->tm_sec);
                           break;
                        }
                     }

                     for(idx = 0;  idx < MAX_SS;  idx++)
                        TransFlag[idx] = 1;

                     TimeCFlag = 0;
                  }
               }
            }
            break;

            case UART1_ID:
            case UART2_ID:
            case UART3_ID:
            case UART4_ID:
            case UART5_ID:
            case UART6_ID:
            case UART7_ID:
            case UART8_ID:
            case UART9_ID:
            case UART10_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               typeindex = GetUartType(RxParseBuff.Value[i]);
               if(typeindex < MAX_UART_TYPE)
               {
                 UartType[msgindex-UART1_ID] = typeindex;
                 fp = fopen("/setup/uarttype.txt", "w");
                 if ( fp != NULL )
                 {
                 	 fprintf(fp, "%d.%d.%d.%d.%d.%d.%d.%d.%d.%d\n", UartType[0], UartType[1], UartType[2], UartType[3], UartType[4], UartType[5], UartType[6], UartType[7], UartType[8], UartType[9]);
                 	 fclose(fp);
                 }
               }
               break;

            case LOGINID_ID:
               LoginFlag = 0;
               if(strcmp(RxParseBuff.Value[i], LoginID) == 0)
                  LoginOKFlag = 1;
               else
                  LoginOKFlag = 0;
               break;

            case LOGINPWD_ID:
               LoginFlag = 0;
               if(strcmp(RxParseBuff.Value[i], LoginPWD) == 0)
                  LoginOKFlag = 1;
               else
                  LoginOKFlag = 0;
               break;

            case GWCODE_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  //RemoveQutation(RxParseBuff.Value[i], GWModel, strlen(RxParseBuff.Value[i]));
                  //strcpy(GWCode, RxParseBuff.Value[i]);
                  fp = fopen("/setup/gwcode.txt", "w");
                  if ( fp != NULL )
                  {
                     fprintf(fp, "%s\n", GWModel);
                     fclose(fp);
                  }
               }
               break;

            case GWVER_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  //RemoveQutation(RxParseBuff.Value[i], FWVersion, strlen(RxParseBuff.Value[i]));
                  //strcpy(GWVer, RxParseBuff.Value[i]);
                  fp = fopen("/setup/gwver.txt", "w");
                  if ( fp != NULL )
                  {
                      fprintf(fp, "%s\n", FWVersion);
                      fclose(fp);
                  }
               }
               break;

            case DHCP_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               if(strcmp(RxParseBuff.Value[i], "\"enable\"") == 0)      	DHCPFlag = 1;
               else if(strcmp(RxParseBuff.Value[i], "\"disable\"") == 0)  DHCPFlag = 0;
							 fp = fopen("/setup/dhcpflag.txt", "w");
							 if ( fp != NULL )
							 {
								 sprintf(temp, "%d", DHCPFlag);
								 fprintf(fp, "%s\n", temp);
								 fclose(fp);
							 }
               break;

            case GATEWAY_ID:
            {
               int  count;

               if(ComType != 1 || CheckPwd == 0)  break;

               count = GetParseValue(RxParseBuff.Value[i]);
               if(count == 4)
               {
                  GWAddr[0] = RxParseVal.Value[0];
                  GWAddr[1] = RxParseVal.Value[1];
                  GWAddr[2] = RxParseVal.Value[2];
                  GWAddr[3] = RxParseVal.Value[3];
							 		fp = fopen("/setup/gwaddr.txt", "w");
							 		if ( fp != NULL )
							 		{
							 			fprintf(fp, "%d.%d.%d.%d\n", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
							  		fclose(fp);
							 		}
               }
               break;
            }

            case IPADDR_ID:
            {
               int  count;

               if(ComType != 1 || CheckPwd == 0)  break;

               count = GetParseValue(RxParseBuff.Value[i]);
               if(count == 4)
               {
                  IPAddr[0] = RxParseVal.Value[0];
                  IPAddr[1] = RxParseVal.Value[1];
                  IPAddr[2] = RxParseVal.Value[2];
                  IPAddr[3] = RxParseVal.Value[3];
							 		fp = fopen("/setup/ipaddr.txt", "w");
							 		if ( fp != NULL )
							 		{
							 			fprintf(fp, "%d.%d.%d.%d\n", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
							  		fclose(fp);
							 		}
               }
               break;
            }

            case NETMASK_ID:
            {
               int  count;

               if(ComType != 1 || CheckPwd == 0)  break;

               count = GetParseValue(RxParseBuff.Value[i]);
               if(count == 4)
               {
                  NetMask[0] = RxParseVal.Value[0];
                  NetMask[1] = RxParseVal.Value[1];
                  NetMask[2] = RxParseVal.Value[2];
                  NetMask[3] = RxParseVal.Value[3];
							 		fp = fopen("/setup/netmask.txt", "w");
							 		if ( fp != NULL )
							 		{
							 			fprintf(fp, "%d.%d.%d.%d\n", NetMask[0], NetMask[1], NetMask[2], NetMask[3]);
							  		fclose(fp);
							 		}
               }
               break;
            }

            case SERVERIP_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               strcpy(ServerIP, RxParseBuff.Value[i]);
               fp = fopen("/setup/serverip.txt", "w");
               if ( fp != NULL )
               {
               	 fprintf(fp, "%s\n", ServerIP);
               	 fclose(fp);
               }
               break;

            case SERVERPORT_ID:
            {
               int  count;

               if(ComType != 1 || CheckPwd == 0)  break;

               count = GetParseValue(RxParseBuff.Value[i]);
               if(count == 1)
               {
                  ServerPort = RxParseVal.Value[0];
							 		fp = fopen("/setup/serverport.txt", "w");
							 		if ( fp != NULL )
							 		{
							 			sprintf(temp, "%d", ServerPort);
							 			fprintf(fp, "%s\n", temp);
							  		fclose(fp);
							 		}
               }
               break;
            }

            case COMCODE_ID:
            case CC0_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  int  idx;

                  strcpy(ComCode, RxParseBuff.Value[i]);
							 		fp = fopen("/setup/comcode.txt", "w");
							 		if ( fp != NULL )
							 		{
							 			fprintf(fp, "%s\n", ComCode);
							  		fclose(fp);
							 		}

                  idx = 0;
									memset(tempCom, 0, sizeof(tempCom));
									for (j = 0; j < strlen(ComCode); j++)
									{
										if ( ComCode[j] != '"' )
                        tempCom[idx++] = ComCode[j];
									}

                  fp = fopen("/setup/testmode.txt", "r");
                  TestMode = 0;
                  if ( fp != NULL )
                  {
                     if (fgets(temp, 64, fp) != NULL)
                     {
                        fclose(fp);
                        TestMode = atoi(temp);
                        if(TestMode == 1)
                        {
                           StartDely[0] = 30;
                           startcnt[0] = StartDely[0] / 5;
                           
                           fp = fopen("/setup/startdly.txt", "w");
                           if ( fp != NULL )
                           {
                              fprintf(fp, "%d\n", StartDely[0]);
                              fclose(fp);
                           }
                           
                           StopDely[0] = 20;
                           stopcnt[0] = StopDely[0] / 5;
                           
                           fp = fopen("/setup/stopdly.txt", "w");
                           if ( fp != NULL )
                           {
                              fprintf(fp, "%d\n", StopDely[0]);
                              fclose(fp);
                           }
                           printf("==================================================================\n");
                           printf("MAIN : Test Case #1 is activated. Every 1 Hour periodic procedure.\n");
                           printf("==================================================================\n");
                        }
                        else if(TestMode == 2)
                        {
                           StartDely[0] = 15;
                           startcnt[0] = StartDely[0] / 5;
                           
                           fp = fopen("/setup/startdly.txt", "w");
                           if ( fp != NULL )
                           {
                              fprintf(fp, "%d\n", StartDely[0]);
                              fclose(fp);
                           }
                           
                           StopDely[0] = 30;
                           stopcnt[0] = StopDely[0] / 5;
                           
                           fp = fopen("/setup/stopdly.txt", "w");
                           if ( fp != NULL )
                           {
                              fprintf(fp, "%d\n", StopDely[0]);
                              fclose(fp);
                           }
                           printf("==================================================================\n");
                           printf("MAIN : Test Case #2 is activated. Every 3 Hour periodic procedure.\n");
                           printf("       (... 11 ~ 14시, 14 ~ 17시, 17 ~ 20시 ...)                    \n");
                           printf("==================================================================\n");
                        }
                        else if(TestMode == 3 || TestMode == 4)
                        {
                           StartDely[0] = 10;
                           startcnt[0] = StartDely[0] / 5;
                           
                           fp = fopen("/setup/startdly.txt", "w");
                           if ( fp != NULL )
                           {
                              fprintf(fp, "%d\n", StartDely[0]);
                              fclose(fp);
                           }
                           
                           StopDely[0] = 5;
                           stopcnt[0] = StopDely[0] / 5;
                           
                           fp = fopen("/setup/stopdly.txt", "w");
                           if ( fp != NULL )
                           {
                              fprintf(fp, "%d\n", StopDely[0]);
                              fclose(fp);
                           }
                           #if 0
                           if(TestMode == 3)
                           {
                              strcpy(AdcInfo[4].Type, "\"b\"");
                              strcpy(AdcInfo[5].Type, "\"c\"");
                              strcpy(AdcInfo[18].Type, "\"A\"");
                              strcpy(AdcInfo[19].Type, "\"null\"");
                           }
                           else
                           {
                              strcpy(AdcInfo[4].Type, "\"A\"");
                              strcpy(AdcInfo[5].Type, "\"null\"");
                              strcpy(AdcInfo[18].Type, "\"b\"");
                              strcpy(AdcInfo[19].Type, "\"c\"");
                           }
                           #endif
                           printf("==================================================================\n");
                           printf("MAIN : Test Case #%d is activated. Every 1 Hour periodic procedure.\n", TestMode);
                           printf("==================================================================\n");
                        }
                     }
                     else
                        fclose(fp);
                  }
               }
               break;

            case SMOKESTACK_ID:
            case SC0_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  strcpy(SmokeStack[0], RxParseBuff.Value[i]);
                  fp = fopen("/setup/smokestack.txt", "w");
                  if ( fp != NULL )
                  {
                     fprintf(fp, "%s\n", SmokeStack[0]);
                     fclose(fp);
                  }

                  //memset(tempSmoke[0], 0, sizeof(tempSmoke[0]));
                  //RemoveChar(SmokeStack[0], tempSmoke[0], '"', strlen(SmokeStack[0]));
               }
               break;

            case SC1_ID:
            case SC2_ID:
            case SC3_ID:
            case SC4_ID:
            case SC5_ID:
            case SC6_ID:
            case SC7_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0 && strcmp(RxParseBuff.Value[i], "\"null\"") != 0)
               {
                  strcpy(SmokeStack[msgindex-SC0_ID], RxParseBuff.Value[i]);
                  sprintf(temp, "/setup/smokestack%d.txt", (msgindex-SC0_ID));
                  fp = fopen(temp, "w");
                  if ( fp != NULL )
                  {
                     fprintf(fp, "%s\n", SmokeStack[msgindex-SC0_ID]);
                     fclose(fp);
                  }

                  //memset(tempSmoke[1], 0, sizeof(tempSmoke[1]));
                  //RemoveChar(SmokeStack[1], tempSmoke[1], '"', strlen(SmokeStack[1]));
               }

               if(msgindex == SC7_ID || msgindex == SC3_ID)
               {
                  int   idx, k;

                  Check_Channel_Range();

                  idx = 0;
                  for(k = 0;  k < MAX_CHIM;  k++)
                  {
                     char  tempSM[6];
                  
                     RemoveQutation(SmokeStack[k], tempSM, 6);
                     for(j = 0;  j < MAX_CHIM;  j++)
                     {
                        if(strncmp(tempSM, tempSmoke[j], 3) == 0)
                           break;
                  
                        if(strcmp(tempSmoke[j], "null") == 0)
                        {
                           strcpy(tempSmoke[idx], tempSM);
                           idx++;
                           break;
                        }
                     }
                  }

                  printf("SmokeStack = ");
                  for(k = 0;  k < MAX_CHIM;  k++)
                  {
                     if(strcmp(tempSmoke[k], "null") == 0)
                        break;
                  
                     printf("%s ", tempSmoke[k]);
                  }
                  printf("\n");
               }
               break;

            case SSU1_ID:
            case SSU2_ID:
            case SSU3_ID:
            case SSU4_ID:
            case SSU5_ID:
            case SSU6_ID:
            case SSU7_ID:
            case SSU8_ID:
               if(ComType != 1 || CheckPwd == 0 || ChInfo == 0xFFFF)  break;

               if(strcmp(RxParseBuff.Value[i], "\"n\"") == 0 || strcmp(RxParseBuff.Value[i], "\"u\"") == 0)
               {
                  if(strcmp(RxParseBuff.Value[i], "\"u\"") == 0)  AdcInfoInt[ChInfo].Chimney |=  (0x01 << (msgindex-SSU1_ID));
                  else                                            AdcInfoInt[ChInfo].Chimney &= ~(0x01 << (msgindex-SSU1_ID));

                  if(msgindex == SSU8_ID || msgindex == SSU4_ID)
                  {
                     sprintf(temp, "/setup/chimney%d.txt", ChInfo);
                     fp = fopen(temp, "w");
                     if ( fp != NULL )
                     {
                        fprintf(fp, "0x%X\n", AdcInfoInt[ChInfo].Chimney);
                        fclose(fp);
                     }
                  }
               }
               break;

            case SSC1_ID:
            case SSC2_ID:
            case SSC3_ID:
            case SSC4_ID:
            case SSC5_ID:
            case SSC6_ID:
            case SSC7_ID:
            case SSC8_ID:
               if(ComType != 1 || CheckPwd == 0 || ChInfo == 0xFFFF)  break;

               if(strcmp(RxParseBuff.Value[i], "\"N\"") == 0 || strcmp(RxParseBuff.Value[i], "\"\"") == 0)
               {
                  strcpy(AdcInfoInt[ChInfo].PFacility[msgindex-SSC1_ID], "\"null\"");
               }
               else
               {
                  strcpy(AdcInfoInt[ChInfo].PFacility[msgindex-SSC1_ID], RxParseBuff.Value[i]);
               }

               if(msgindex == SSC4_ID)
               {
                  sprintf(temp, "/setup/pcode%d.txt", ChInfo);
                  fp = fopen(temp, "w");
                  if ( fp != NULL )
                  {
                     fprintf(fp, "%s;%s;%s;%s\n", AdcInfoInt[ChInfo].PFacility[0], AdcInfoInt[ChInfo].PFacility[1], AdcInfoInt[ChInfo].PFacility[2], 
                             AdcInfoInt[ChInfo].PFacility[3]);
                     fclose(fp);
                  }
               }

               if(msgindex == SSC8_ID)
               {
                  sprintf(temp, "/setup/pcode%d.txt", ChInfo);
                  fp = fopen(temp, "w");
                  if ( fp != NULL )
                  {
                     fprintf(fp, "%s;%s;%s;%s;%s;%s;%s;%s\n", AdcInfoInt[ChInfo].PFacility[0], AdcInfoInt[ChInfo].PFacility[1], AdcInfoInt[ChInfo].PFacility[2], 
                             AdcInfoInt[ChInfo].PFacility[3], AdcInfoInt[ChInfo].PFacility[4], AdcInfoInt[ChInfo].PFacility[5], AdcInfoInt[ChInfo].PFacility[6], 
                             AdcInfoInt[ChInfo].PFacility[7]);
                     fclose(fp);
                  }
               }
               break;


            case GW_TYPE_ID:
               if(ComType != 1 || CheckPwd == 0)   break;

               if(strcmp(RxParseBuff.Value[i], "\"N\"") == 0 || strcmp(RxParseBuff.Value[i], "\"\"") == 0)
               {
                  GW_Type = 0x00;
               }
               else
               {
                  memset(temp, 0x00, sizeof(temp));
                  RemoveQutation(RxParseBuff.Value[i], temp, sizeof(RxParseBuff.Value[i]));
                  GW_Type = (int)strtol(temp, NULL, 16);
               }

               fp = fopen("/setup/gwtype.txt", "w");
               if ( fp != NULL )
               {
                  fprintf(fp, "%X\n", GW_Type);
                  fclose(fp);
               }
               break;

            case CENTURY_ID:
            case YEAR_ID:
            case MONTH_ID:
            case DATE_ID:
            case HOUR_ID:
            case MINUTE_ID:
            case SECOND_ID:
            {
               int  count;

               if(ComType != 1 || CheckPwd == 0)  break;

               count = GetParseValue(RxParseBuff.Value[i]);
               if(count == 1)
               {
                  YearDateTime[msgindex-CENTURY_ID] = RxParseVal.Value[0];
               }
               break;
            }

            case A_CH_ID:
            {
               char  digit, idx;
            
               if(ComType != 1 || CheckPwd == 0)  break;
            
               if(strcmp(RxParseBuff.Value[i], "\"null\"") == 0)
               {
                  ChInfo = 0xFFFF;
                  break;
               }

               memset((uint8_t *)&temp, 0x00, MAXPARSEMSG);
               idx = 0;
               for(j = 0;  j < strlen(RxParseBuff.Value[i]);  j++)
               {
                  digit = RxParseBuff.Value[i][j];
                  if(isdigit((uint8_t)digit))   temp[idx++] = digit;
               }
               if (idx == 0)
               {
                  ChInfo = 0xFFFF;
                  break;
               }

               ChInfo = atoi(temp) + SubBDID * MAX_SUB_CH;
               break;
            }

            case A_TYPE_ID:
               if(ComType != 1 || CheckPwd == 0 || ChInfo == 0xFFFF)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  memset(AdcInfo[ChInfo].Type, 0x00, 10);
                  strcpy(AdcInfo[ChInfo].Type, RxParseBuff.Value[i]);
                  memset(AdcInfoInt[ChInfo].Type, 0x00, 10);
                  strcpy(AdcInfoInt[ChInfo].Type, RxParseBuff.Value[i]);
                  SaveAdcFile(ChInfo);
               }
               break;

            case  A_STS_ID:
               if(ComType != 1 || CheckPwd == 0 || ChInfo == 0xFFFF)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  memset(AdcInfo[ChInfo].Status, 0x00, 10);
                  strcpy(AdcInfo[ChInfo].Status, RxParseBuff.Value[i]);
                  memset(AdcInfoInt[ChInfo].Status, 0x00, 10);
                  strcpy(AdcInfoInt[ChInfo].Status, RxParseBuff.Value[i]);
                  SaveAdcFile(ChInfo);
               }
               break;

            case  A_MIN_ID:
            case  A_REF_ID:
            case  A_MAX_ID:
            {
               int      j, idx, digit;
               int      minus;
               char     temp[10];

               if(ComType != 1 || CheckPwd == 0 || ChInfo == 0xFFFF)  break;

               memset((uint8_t *)&temp, 0x00, 10);
               idx = 0;
               minus = 1;
               if(RxParseBuff.Value[i][1] == '-')  minus = -1;

               for(j = 0;  j < strlen(RxParseBuff.Value[i]);  j++)
               {
                  digit = RxParseBuff.Value[i][j];
                  if(isdigit((uint8_t)digit))   temp[idx++] = digit;
                  else if(digit == '.')         temp[idx++] = digit;
               }

               if(idx > 0)
               {
                  if(msgindex == A_MIN_ID)
                  {
                     AdcInfo[ChInfo].Min = (int)(atof(temp) * 10 * minus);
                     AdcInfoInt[ChInfo].Min = (int)(atof(temp) * 10 * minus);
                  }
                  if(msgindex == A_REF_ID)   
                  {
                     AdcInfo[ChInfo].Ref = (int)(atof(temp) * 10 * minus);
                     AdcInfoInt[ChInfo].Ref = (int)(atof(temp) * 10 * minus);
                  }
                  if(msgindex == A_MAX_ID)   
                  {
                     AdcInfo[ChInfo].Max = (int)(atof(temp) * 10 * minus);
                     AdcInfoInt[ChInfo].Max = (int)(atof(temp) * 10 * minus);
                  }
                  SaveAdcFile(ChInfo);
               }
               break;
            }

            case  A_FACI_ID:
               if(ComType != 1 || CheckPwd == 0 || ChInfo == 0xFFFF)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  memset(AdcInfo[ChInfo].Facility, 0x00, 10);
                  strcpy(AdcInfo[ChInfo].Facility, RxParseBuff.Value[i]);
                  memset(AdcInfoInt[ChInfo].Facility, 0x00, 10);
                  strcpy(AdcInfoInt[ChInfo].Facility, RxParseBuff.Value[i]);
                  SaveAdcFile(ChInfo);
               }
               break;

            case  A_FACIN_ID:
               if(ComType != 1 || CheckPwd == 0 || ChInfo == 0xFFFF)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  memset(AdcInfo[ChInfo].Option, 0x00, 10);
                  strcpy(AdcInfo[ChInfo].Option, RxParseBuff.Value[i]);
                  memset(AdcInfoInt[ChInfo].Option, 0x00, 10);
                  strcpy(AdcInfoInt[ChInfo].Option, RxParseBuff.Value[i]);
                  SaveAdcFile(ChInfo);
               }
               break;

            case  A_OPT_ID:
               if(ComType != 1 || CheckPwd == 0 || ChInfo == 0xFFFF)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  int      j, idx, digit;
                  char     temp[10];

                  //memset(AdcInfo[ChInfo].Option, 0x00, 10);
                  //strcpy(AdcInfo[ChInfo].Option, RxParseBuff.Value[i]);

                  memset((uint8_t *)&temp, 0x00, 10);
                  idx = 0;
                  for(j = 0;  j < strlen(RxParseBuff.Value[i]);  j++)
                  {
                     digit = RxParseBuff.Value[i][j];
                     if(isdigit((uint8_t)digit))   temp[idx++] = digit;
                  }

                  AdcInfo[ChInfo].OptValue = 0;
                  AdcInfoInt[ChInfo].OptValue = 0;
                  if(idx > 0)
                  {
                     AdcInfo[ChInfo].OptValue = atoi(temp);
                     AdcInfoInt[ChInfo].OptValue = atoi(temp);
                  }
                  SaveAdcFile(ChInfo);
               }
               break;
            
            case  RELA_ID:
               if(ComType != 1 || CheckPwd == 0)  break;

               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  int      j, idx;
                  char     *subtok1, *subtok2;
                  char     ctemp[20];

                  memset(ctemp, 0x00, 20);
                  strcpy(ctemp, &RxParseBuff.Value[i][1]);     // remove '{'
                  ctemp[strlen(ctemp) - 1] = '\0';             // remove '}'
                  subtok1 = strtok(ctemp, ";");
                  if(subtok1 != NULL && strcmp(subtok1, "\"\"") != 0)
                  {
                     subtok2 = strtok(NULL, ";");

                     idx = 0;
                     for(j = 0;  j < MAX_SUB_CH;  j++)
                     {
                        if(strcmp(AdcInfo[SubBDID * MAX_SUB_CH + j].Facility, subtok1) == 0)
                        {
                           idx = 1;
                           break;
                        }
                     }

                     if(idx == 1)
                     {
                        strcpy(AdcInfo[SubBDID * MAX_SUB_CH + j].Facility,  subtok1);
                        strcpy(AdcInfo[SubBDID * MAX_SUB_CH + j].PFacility, subtok2);
                     }
                  }
                  if (strcmp(AdcInfo[SubBDID * MAX_SUB_CH + j].PFacility, "\"\"") == 0)
                  {
                  	strcpy(AdcInfo[SubBDID * MAX_SUB_CH + j].PFacility, "\"null\"");
                  }
                  SaveAdcFile(SubBDID * MAX_SUB_CH + j);
                  //SaveAdcFile(j);
               }

               ComType = 0;
               TypeID = ESP_RELA;
               break;

            case  MAC_ID:
               if(strcmp(RxParseBuff.Value[i], "\"\"") != 0)
               {
                  int      idx;
                  char     *subtok1;
                  char     ctemp[40];

                  memset(ctemp, 0x00, 30);
                  strcpy(ctemp, &RxParseBuff.Value[i][1]);     // remove '{'
                  ctemp[strlen(ctemp) - 1] = '\0';             // remove '}'

                  fp = fopen("/setup/macaddr.txt", "w");
                  if ( fp != NULL )
                  {
                     fprintf(fp, "%s\n", ctemp);
                     fclose(fp);
                  }
                  else
                  {
                     sprintf(ctemp, "echo %s > /setup/macaddr.txt", ctemp);
                     system(ctemp);
                  }
               }
               break;

            case PASSWORD_ID:
               //printf("ComType=%d, CheckPwd=%d\n", ComType, CheckPwd);
               if((ComType == 1) || (ComType == 0 && CheckPwd == 0))
                  PwdFlag = 1;
               break;

            default:
               break;
         }
      }
   }

   if(PwdFlag == 1)
   {
      ComType = 0;
      TypeID = ESP_PASSWD;
   }

   for(i = 0;  i < MAX_CH;  i++)
   {
      if(strcmp(AdcInfo[i].Type, "\"null\"") == 0 && prev_state[i] == 1)
      {
         memset(AdcInfo[i].Status, 0x00, 10);
         strcpy(AdcInfo[i].Status, "\"null\"");
         memset(AdcInfo[i].Facility, 0x00, 10);
         strcpy(AdcInfo[i].Facility, "\"null\"");
         memset(AdcInfo[i].PFacility, 0x00, 10);
         strcpy(AdcInfo[i].PFacility, "\"null\"");
         memset(AdcInfo[i].Option, 0x00, 10);
         strcpy(AdcInfo[i].Option, "\"null\"");
         AdcInfo[i].Min = 0;
         AdcInfo[i].Max = 0;
         AdcInfo[i].Ref = 0;
         AdcInfo[i].OptValue = 0;
         SaveAdcFile(i);

         memset(AdcInfoInt[i].Status, 0x00, 10);
         strcpy(AdcInfoInt[i].Status, "\"null\"");
         memset(AdcInfoInt[i].Facility, 0x00, 10);
         strcpy(AdcInfoInt[i].Facility, "\"null\"");
         memset(AdcInfoInt[i].PFacility[0], 0x00, 10);
         strcpy(AdcInfoInt[i].PFacility[0], "\"null\"");
         memset(AdcInfoInt[i].PFacility[1], 0x00, 10);
         strcpy(AdcInfoInt[i].PFacility[1], "\"null\"");
         memset(AdcInfoInt[i].PFacility[2], 0x00, 10);
         strcpy(AdcInfoInt[i].PFacility[2], "\"null\"");
         memset(AdcInfoInt[i].PFacility[3], 0x00, 10);
         strcpy(AdcInfoInt[i].PFacility[3], "\"null\"");
         memset(AdcInfoInt[i].Option, 0x00, 10);
         strcpy(AdcInfoInt[i].Option, "\"null\"");
         AdcInfoInt[i].Min = 0;
         AdcInfoInt[i].Max = 0;
         AdcInfoInt[i].Ref = 0;
         AdcInfoInt[i].OptValue = 0;

         AdcInfoInt[i].Chimney = 0x00;
         sprintf(temp, "/setup/chimney%d.txt", i);
         fp = fopen(temp, "w");
         if ( fp != NULL )
         {
            fprintf(fp, "0x%X\n", AdcInfoInt[i].Chimney);
            fclose(fp);
         }
      
         strcpy(AdcInfoInt[i].PFacility[0], "\"null\"");
         strcpy(AdcInfoInt[i].PFacility[1], "\"null\"");
         strcpy(AdcInfoInt[i].PFacility[2], "\"null\"");
         strcpy(AdcInfoInt[i].PFacility[3], "\"null\"");
         sprintf(temp, "/setup/pcode%d.txt", i);
         fp = fopen(temp, "w");
         if ( fp != NULL )
         {
            fprintf(fp, "%s;%s;%s;%s\n", AdcInfoInt[i].PFacility[0], AdcInfoInt[i].PFacility[1], AdcInfoInt[i].PFacility[2], AdcInfoInt[i].PFacility[3]);
            fclose(fp);
         }
      }
   }
}

void MakeTxData(int	fd)
{
   int scnt1, scnt2;
   int  i, j;
   int  ecount;
   char ctemp[20];

   //printf("ComType=%d\n", ComType);
   if(ComType == 0)
   {
      TxBuff1Cnt = 0;
      memset(TxBuff1, 0x00, BUFSIZE);
      //printf("TypeID=%d\n", TypeID);

      switch(TypeID)
      {
         case ESP_GW_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;

            if((GW_Type & 0x7F) == 2)
            {
               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[GWCODE_ID]);
               TxBuff1Cnt += strlen(HeaderString[GWCODE_ID])+1;
               sprintf(TxBuff1, "%s\"%s\",", TxBuff1, GWModelT);
               TxBuff1Cnt += strlen(GWModelT)+3;
               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[GWVER_ID]);
               TxBuff1Cnt += strlen(HeaderString[GWVER_ID])+1;
               sprintf(TxBuff1, "%s\"%s\",", TxBuff1, FWVersionT);
               TxBuff1Cnt += strlen(FWVersionT)+3;
            }
            else if((GW_Type & 0x7F) == 1)
            {
               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[GWCODE_ID]);
               TxBuff1Cnt += strlen(HeaderString[GWCODE_ID])+1;
               sprintf(TxBuff1, "%s\"%s\",", TxBuff1, GWModelM);
               TxBuff1Cnt += strlen(GWModelM)+3;
               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[GWVER_ID]);
               TxBuff1Cnt += strlen(HeaderString[GWVER_ID])+1;
               sprintf(TxBuff1, "%s\"%s\",", TxBuff1, FWVersionM);
               TxBuff1Cnt += strlen(FWVersionM)+3;
            }
            else
            {
               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[GWCODE_ID]);
               TxBuff1Cnt += strlen(HeaderString[GWCODE_ID])+1;
               sprintf(TxBuff1, "%s\"%s\",", TxBuff1, GWModel);
               TxBuff1Cnt += strlen(GWModel)+3;
               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[GWVER_ID]);
               TxBuff1Cnt += strlen(HeaderString[GWVER_ID])+1;
               sprintf(TxBuff1, "%s\"%s\",", TxBuff1, FWVersion);
               TxBuff1Cnt += strlen(FWVersion)+3;
            }
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[GW_TYPE_ID]);
            TxBuff1Cnt += strlen(HeaderString[GW_TYPE_ID])+1;
            sprintf(TxBuff1, "%s\"%02X\"}", TxBuff1, GW_Type);
            TxBuff1Cnt += 5;
            break;

         case ESP_NW_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[DHCP_ID]);
            TxBuff1Cnt += strlen(HeaderString[DHCP_ID])+1;
            if(DHCPFlag == 1) 
            {
               sprintf(TxBuff1, "%s\"enable\",", TxBuff1);
               TxBuff1Cnt += 9;
            }
            else
            {
               sprintf(TxBuff1, "%s\"disable\",", TxBuff1);
               TxBuff1Cnt += 10;
            }
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[GATEWAY_ID]);
            TxBuff1Cnt += strlen(HeaderString[GATEWAY_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"%d.%d.%d.%d\"", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[IPADDR_ID]);
            TxBuff1Cnt += strlen(HeaderString[IPADDR_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"%d.%d.%d.%d\"", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[NETMASK_ID]);
            TxBuff1Cnt += strlen(HeaderString[NETMASK_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"%d.%d.%d.%d\"", NetMask[0], NetMask[1], NetMask[2], NetMask[3]);
            sprintf(TxBuff1, "%s%s}", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            break;

         case ESP_SVR_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[SERVERIP_ID]);
            TxBuff1Cnt += strlen(HeaderString[SERVERIP_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, ServerIP);
            TxBuff1Cnt += strlen(ServerIP)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[SERVERPORT_ID]);
            TxBuff1Cnt += strlen(HeaderString[SERVERPORT_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"%d\"", ServerPort);
            sprintf(TxBuff1, "%s%s}", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            break;

         case ESP_COMP_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[CC0_ID]);
            TxBuff1Cnt += strlen(HeaderString[CC0_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, ComCode);
            TxBuff1Cnt += strlen(ComCode)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[SC0_ID]);
            TxBuff1Cnt += strlen(HeaderString[SC0_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, SmokeStack[0]);
            TxBuff1Cnt += strlen(SmokeStack[0])+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[SC1_ID]);
            TxBuff1Cnt += strlen(HeaderString[SC1_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, SmokeStack[1]);
            TxBuff1Cnt += strlen(SmokeStack[1])+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[SC2_ID]);
            TxBuff1Cnt += strlen(HeaderString[SC2_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, SmokeStack[2]);
            TxBuff1Cnt += strlen(SmokeStack[2])+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[SC3_ID]);
            TxBuff1Cnt += strlen(HeaderString[SC3_ID])+1;
            sprintf(TxBuff1, "%s%s}", TxBuff1, SmokeStack[3]);
            TxBuff1Cnt += strlen(SmokeStack[3])+1;
            break;

         case ESP_DT_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[DATETIME_ID]);
            TxBuff1Cnt += strlen(HeaderString[DATETIME_ID])+1;
            memset(ctemp, 0x00, 20);
            ticks = time(NULL) + TIMEGAP;	// (KST)
            lt = localtime(&ticks);
            sprintf(ctemp, "\"%04d%02d%02d%02d%02d\"", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min);
            sprintf(TxBuff1, "%s%s}", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            break;

         case ESP_A_VAL_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[STATUS_ID]);
            TxBuff1Cnt += strlen(HeaderString[STATUS_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"online\"");
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[DATETIME_ID]);
            TxBuff1Cnt += strlen(HeaderString[DATETIME_ID])+1;
            memset(ctemp, 0x00, 20);
						ticks = time(NULL) + TIMEGAP;	// (KST)
						lt = localtime(&ticks);
            sprintf(ctemp, "\"%04d%02d%02d%02d%02d\"", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min);
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;

            for(i = 0;  i < MAX_SUB_CH;  i++)
            {
               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[VALUE1_ID + i]);
               TxBuff1Cnt += strlen(HeaderString[VALUE1_ID + i])+1;

               j = MAX_SUB_CH * SubBDID + i;
               memset(ctemp, 0x00, 20);
               if(strcmp(AdcInfo[j].Type, "\"null\"") == 0)   sprintf(ctemp, "\"null\"");
               else if(ADC_Value[j] < 0)                      sprintf(ctemp, "\"-%d.%d\"", (abs(ADC_Value[j])/10), (abs(ADC_Value[j])%10));
               else if(ADC_Value[j] == 0)                     sprintf(ctemp, "\"%d\"", ADC_Value[j]);
               else                                           sprintf(ctemp, "\"%d.%d\"", (ADC_Value[j]/10), (ADC_Value[j]%10));

               if(i == MAX_SUB_CH - 1)    sprintf(TxBuff1, "%s%s}", TxBuff1, ctemp);
               else                       sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
               TxBuff1Cnt += strlen(ctemp)+1;
            }
            break;

         case ESP_UART_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            i = 3 - 1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[UART1_ID + i]);
            TxBuff1Cnt += strlen(HeaderString[UART1_ID + i])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, UARTTypeString[UartType[i]]);
            TxBuff1Cnt += strlen(UARTTypeString[UartType[i]])+1;
            i = 4 - 1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[UART1_ID + i]);
            TxBuff1Cnt += strlen(HeaderString[UART1_ID + i])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, UARTTypeString[UartType[i]]);
            TxBuff1Cnt += strlen(UARTTypeString[UartType[i]])+1;
            i = 6 - 1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[UART1_ID + i]);
            TxBuff1Cnt += strlen(HeaderString[UART1_ID + i])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, UARTTypeString[UartType[i]]);
            TxBuff1Cnt += strlen(UARTTypeString[UartType[i]])+1;
            i = 7 - 1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[UART1_ID + i]);
            TxBuff1Cnt += strlen(HeaderString[UART1_ID + i])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, UARTTypeString[UartType[i]]);
            TxBuff1Cnt += strlen(UARTTypeString[UartType[i]])+1;
            i = 8 - 1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[UART1_ID + i]);
            TxBuff1Cnt += strlen(HeaderString[UART1_ID + i])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, UARTTypeString[UartType[i]]);
            TxBuff1Cnt += strlen(UARTTypeString[UartType[i]])+1;
            i = 10 - 1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[UART1_ID + i]);
            TxBuff1Cnt += strlen(HeaderString[UART1_ID + i])+1;
            sprintf(TxBuff1, "%s%s}", TxBuff1, UARTTypeString[UartType[i]]);
            TxBuff1Cnt += strlen(UARTTypeString[UartType[i]])+1;
            break;

         case ESP_A_TYPE_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;

            for(i = 0;  i < MAX_SUB_CH;  i++)
            {
               memset(ctemp, 0x00, 20);
               sprintf(ctemp, "\"a_type%d\"", i);
               sprintf(TxBuff1, "%s%s:", TxBuff1, ctemp);
               TxBuff1Cnt += strlen(ctemp)+1;

               j = MAX_SUB_CH * SubBDID + i;
               if(i == MAX_SUB_CH - 1)    sprintf(TxBuff1, "%s%s}", TxBuff1, AdcInfo[j].Type);
               else                       sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfo[j].Type);
               TxBuff1Cnt += strlen(AdcInfo[j].Type)+1;
            }
            break;

         case ESP_A_FACI_ID:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;

            for(i = 0;  i < MAX_SUB_CH;  i++)
            {
               memset(ctemp, 0x00, 20);
               sprintf(ctemp, "\"a_faci%d\"", i);
               sprintf(TxBuff1, "%s%s:", TxBuff1, ctemp);
               TxBuff1Cnt += strlen(ctemp)+1;

               j = MAX_SUB_CH * SubBDID + i;
               if(i == MAX_SUB_CH - 1)    sprintf(TxBuff1, "%s%s}", TxBuff1, AdcInfo[j].Facility);
               else                       sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfo[j].Facility);
               TxBuff1Cnt += strlen(AdcInfo[j].Facility)+1;
            }
            break;

         case ESP_A_STS:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;

            for(i = 0;  i < MAX_SUB_CH;  i++)
            {
               memset(ctemp, 0x00, 20);
               sprintf(ctemp, "\"a_sts%d\"", i);
               sprintf(TxBuff1, "%s%s:", TxBuff1, ctemp);
               TxBuff1Cnt += strlen(ctemp)+1;

               j = MAX_SUB_CH * SubBDID + i;
               if(i == MAX_SUB_CH - 1)    sprintf(TxBuff1, "%s%s}", TxBuff1, AdcInfo[j].Status);
               else                       sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfo[j].Status);
               TxBuff1Cnt += strlen(AdcInfo[j].Status)+1;
            }
            break;

         case ESP_A_CHIMNEY:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;

            for(i = 0;  i < MAX_SUB_CH;  i++)
            {
               memset(ctemp, 0x00, 20);
               sprintf(ctemp, "\"a_chim%d\"", i);
               sprintf(TxBuff1, "%s%s:", TxBuff1, ctemp);
               TxBuff1Cnt += strlen(ctemp)+1;

               j = MAX_SUB_CH * SubBDID + i;
               ecount = AdcInfoInt[j].Chimney;
               sprintf(TxBuff1, "%s\"", TxBuff1);
               TxBuff1Cnt++;
               for(j = 0;  j < MAX_CHIM;  j++)
               {
                  if(ecount & (0x01 << j))   sprintf(TxBuff1, "%su", TxBuff1);
                  else                       sprintf(TxBuff1, "%sn", TxBuff1);
                  TxBuff1Cnt++;
               }
               sprintf(TxBuff1, "%s\"", TxBuff1);
               TxBuff1Cnt++;

               if(i == MAX_SUB_CH - 1)    sprintf(TxBuff1, "%s}", TxBuff1);
               else                       sprintf(TxBuff1, "%s,", TxBuff1);
               TxBuff1Cnt++;
            }
            break;

         case ESP_ADC0:
         case ESP_ADC1:
         case ESP_ADC2:
         case ESP_ADC3:
         case ESP_ADC4:
         case ESP_ADC5:
         case ESP_ADC6:
         case ESP_ADC7:
         case ESP_ADC8:
         case ESP_ADC9:
         case ESP_ADC10:
         case ESP_ADC11:
         case ESP_ADC12:
         case ESP_ADC13:
         case ESP_ADC14:
         case ESP_ADC15:
            i = TypeID - ESP_ADC0 + SubBDID * MAX_SUB_CH;
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_CH_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_CH_ID])+1;
            memset(ctemp, 0x00, 20);
            //if(i <= 9)  sprintf(ctemp, "\"%d\"", i);
            //else        sprintf(ctemp, "\"%c\"", (char)(i - 10 + 'A'));
            sprintf(ctemp, "\"%d\"", i % MAX_SUB_CH);
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;

            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_TYPE_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_TYPE_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfo[i].Type);
            TxBuff1Cnt += strlen(AdcInfo[i].Type)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_STS_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_STS_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfo[i].Status);
            TxBuff1Cnt += strlen(AdcInfo[i].Status)+1;

            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_MIN_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_MIN_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"%0.1f\"", (double)AdcInfo[i].Min/10);
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_REF_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_REF_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"%0.1f\"", (double)AdcInfo[i].Ref/10);
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_MAX_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_MAX_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"%0.1f\"", (double)AdcInfo[i].Max/10);
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;

            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_FACI_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_FACI_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfo[i].Facility);
            TxBuff1Cnt += strlen(AdcInfo[i].Facility)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_OPT_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_OPT_ID])+1;
            memset(ctemp, 0x00, 20);
            sprintf(ctemp, "\"%d\"", AdcInfo[i].OptValue);
            sprintf(TxBuff1, "%s%s,", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[A_FACIN_ID]);
            TxBuff1Cnt += strlen(HeaderString[A_FACIN_ID])+1;
            sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfo[i].Option);
            TxBuff1Cnt += strlen(AdcInfo[i].Option)+1;

            for(j = 0;  j < MAX_CHIM;  j++)
            {
               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[SSU1_ID+j]);
               TxBuff1Cnt += strlen(HeaderString[SSU1_ID+j])+1;
               if(AdcInfoInt[i].Chimney & (0x01 << j))
               {
                  sprintf(TxBuff1, "%s\"u\",", TxBuff1);
                  TxBuff1Cnt += 4;
               }
               else
               {
                  sprintf(TxBuff1, "%s\"n\",", TxBuff1);
                  TxBuff1Cnt += 4;
               }

               sprintf(TxBuff1, "%s%s:", TxBuff1, HeaderString[SSC1_ID+j]);
               TxBuff1Cnt += strlen(HeaderString[SSC1_ID+j])+1;
               if(strcmp(AdcInfoInt[i].PFacility[j], "\"null\"") == 0 || strcmp(AdcInfoInt[i].PFacility[j], "\"\"") == 0)
               {
                  sprintf(TxBuff1, "%s\"\",", TxBuff1);
                  TxBuff1Cnt += 3;
               }
               else
               {
                  sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfoInt[i].PFacility[j]);
                  TxBuff1Cnt += strlen(AdcInfoInt[i].PFacility[j])+1;
               }
            }
            TxBuff1[TxBuff1Cnt - 1] = '}';
            break;

         case  ESP_RELA:
            ecount = 0;

            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            for(i = 0;  i < MAX_SUB_CH;  i++)
            {
               j = MAX_SUB_CH * SubBDID + i;
               if(strcmp(AdcInfo[j].Facility, "\"null\"") != 0 && strcmp(AdcInfo[j].Facility, "\"\"") != 0)
               //if(strcmp(AdcInfo[j].Facility, "\"null\"") != 0 && strcmp(AdcInfo[j].Facility, "\"\"") != 0 && AdcInfo[j].Facility[1] == 'E')
               {
                  sprintf(TxBuff1, "%s%s:", TxBuff1, AdcInfo[j].Facility);
                  TxBuff1Cnt += strlen(AdcInfo[j].Facility)+1;
                  sprintf(TxBuff1, "%s%s,", TxBuff1, AdcInfo[j].PFacility);
                  TxBuff1Cnt += strlen(AdcInfo[j].PFacility)+1;
                  ecount++;
               }
            }
            if(ecount == 0)   
            {
               sprintf(TxBuff1, "%s\"null\":\"null\",", TxBuff1);
               TxBuff1Cnt += 14;
            }
            TxBuff1[TxBuff1Cnt - 1] = '}';
            break;

         case  ESP_PASSWD:
            sprintf(TxBuff1, "{");
            TxBuff1Cnt++;
            sprintf(TxBuff1, "%s\"pw\":", TxBuff1);
            TxBuff1Cnt += (4 + 1);
            memset(ctemp, 0x00, 20);
            if(CheckPwd == 1) sprintf(ctemp, "\"success\"");
            else              sprintf(ctemp, "\"fail\"");
            sprintf(TxBuff1, "%s%s}", TxBuff1, ctemp);
            TxBuff1Cnt += strlen(ctemp)+1;
            break;

         default:
            break;
      }

      //printf("***************************************************\r\n");
      //for(i = 0;  i < RxParseBuff.Count;  i++)
      //{
      //   printf("Parse Data=%s, Value=%s\r\n", RxParseBuff.Header[i], RxParseBuff.Value[i]);
      //}
      //printf("---------------------------------------------------\r\n");
      if(TxBuff1Cnt > 0)
      {
      	//UartTx1();
				scnt1 = 0; scnt2 = 0;
				while (scnt2 < TxBuff1Cnt)
				{
					scnt1 = write(fd, (TxBuff1 + scnt2), TxBuff1Cnt);
					scnt2 += scnt1;
				}
      }
      printf("Length=%d-%d, String=%s\n", TxBuff1Cnt, strlen(TxBuff1), TxBuff1);
      TxBuff1Cnt = 0;
      memset(TxBuff1, 0x00, BUFSIZE);
      memset((uint8_t *) &TxParseBuff, 0x00, sizeof(ParseMsg));
      memset((uint8_t *) &RxParseBuff, 0x00, sizeof(ParseMsg));
      printf("***************************************************\r\n");
      return;
   }

   TxParseBuff.Count = 0;
   for(i = 0;  i < RxParseBuff.Count;  i++)
   {
      int  msgindex;

      msgindex = GetMsgIndex(RxParseBuff.Header[i]);
      //printf("MakeTxData:msgindex = %d\n", msgindex);
      if(msgindex < MAX_ID)
      {
         switch(msgindex)
         {
            case CMD_ID:
               continue;

            case TYPE_ID:
               continue;

            case STATUS_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"online\"");
               break;

            case DATETIME_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
					     ticks = time(NULL) + TIMEGAP;	// (KST)
		           lt = localtime(&ticks);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%04d%02d%02d%02d%02d\"", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min);
               break;

            case VALUE1_ID:
            case VALUE2_ID:
            case VALUE3_ID:
            case VALUE4_ID:
            case VALUE5_ID:
            case VALUE6_ID:
            case VALUE7_ID:
            case VALUE8_ID:
            case VALUE9_ID:
            case VALUE10_ID:
            case VALUE11_ID:
            case VALUE12_ID:
            case VALUE13_ID:
            case VALUE14_ID:
            case VALUE15_ID:
            case VALUE16_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               if(ADC_Value[msgindex - VALUE1_ID] < 0)
                  sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"-%d.%d\"", (abs(ADC_Value[msgindex - VALUE1_ID])/10), (abs(ADC_Value[msgindex - VALUE1_ID])%10));
               else if(ADC_Value[msgindex - VALUE1_ID] == 0)
                  sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d\"", ADC_Value[msgindex - VALUE1_ID]);
               else
                  sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d.%d\"", (ADC_Value[msgindex - VALUE1_ID]/10), (ADC_Value[msgindex - VALUE1_ID]%10));
               break;

            case UART1_ID:
            case UART2_ID:
            case UART3_ID:
            case UART4_ID:
            case UART5_ID:
            case UART6_ID:
            case UART7_ID:
            case UART8_ID:
            case UART9_ID:
            case UART10_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               if(UartType[msgindex-UART1_ID] == 1)      sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"lora_rcv\"");
               else if(UartType[msgindex-UART1_ID] == 2) sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"lora_poll\"");
               else if(UartType[msgindex-UART1_ID] == 3) sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"watt_meter\"");
               else                                      sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"null\"");
               break;

            case LOGINID_ID:
               if(LoginFlag == 0)
               {
                  sprintf(TxParseBuff.Header[TxParseBuff.Count], "\"login_result\"");
                  if(LoginOKFlag == 1) sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"success\"");
                  else                 sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"fail\"");
                  LoginFlag = 1;
               }
               break;

            case LOGINPWD_ID:
               if(LoginFlag == 0)
               {
                  sprintf(TxParseBuff.Header[TxParseBuff.Count], "\"login_result\"");
                  if(LoginOKFlag == 1) sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"success\"");
                  else                 sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"fail\"");
                  LoginFlag = 1;
               }
               break;

            case GWCODE_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value [TxParseBuff.Count], "\"%s\"", GWModel);
               break;

            case GWVER_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value [TxParseBuff.Count], "\"%s\"", FWVersion);
               break;

            case DHCP_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               if(DHCPFlag == 1) sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"enable\"");
               else              sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"disable\"");
               break;

            case GATEWAY_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d.%d.%d.%d\"", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
               break;

            case IPADDR_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d.%d.%d.%d\"", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
               break;

            case NETMASK_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d.%d.%d.%d\"", NetMask[0], NetMask[1], NetMask[2], NetMask[3]);
               break;

            case SERVERIP_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value [TxParseBuff.Count], "%s", ServerIP);
               break;

            case SERVERPORT_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d\"", ServerPort);
               break;

            case COMCODE_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value [TxParseBuff.Count], "%s", ComCode);
               break;

            case SMOKESTACK_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value [TxParseBuff.Count], "%s", SmokeStack[0]);
               break;

            case CENTURY_ID:
            case YEAR_ID:
            case MONTH_ID:
            case DATE_ID:
            case HOUR_ID:
            case MINUTE_ID:
            case SECOND_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d\"", YearDateTime[msgindex-CENTURY_ID]);
               break;

            case A_CH_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d\"", ChInfo%MAX_SUB_CH);
               break;

            case A_TYPE_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "%s", AdcInfo[ChInfo].Type);
               break;

            case  A_STS_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "%s", AdcInfo[ChInfo].Status);
               break;

            case  A_MIN_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%0.1f\"", (double)AdcInfo[ChInfo].Min/10);
               break;

            case  A_REF_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%0.1f\"", (double)AdcInfo[ChInfo].Ref/10);
               break;

            case  A_MAX_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%0.1f\"", (double)AdcInfo[ChInfo].Max/10);
               break;

            case  A_FACI_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "%s", AdcInfo[ChInfo].Facility);
               break;

            case  A_FACIN_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "%s", AdcInfo[ChInfo].Option);
               break;

            case  A_OPT_ID:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"%d\"", AdcInfo[ChInfo].OptValue);
               //sprintf(TxParseBuff.Value[TxParseBuff.Count], "%s", AdcInfo[ChInfo].Option);
               break;

            default:
               strcpy(TxParseBuff.Header[TxParseBuff.Count], RxParseBuff.Header[i]);
               sprintf(TxParseBuff.Value[TxParseBuff.Count], "\"\"");
               break;
         }
         TxParseBuff.Count++;
      }
   }

   TxBuff1Cnt = 0;
   memset(TxBuff1, 0x00, BUFSIZE);
   sprintf(TxBuff1, "{");
   TxBuff1Cnt++;
   //for(i = 0;  i < TxParseBuff.Count;  i++)
   for(i = 1;  i < TxParseBuff.Count;  i++)				// by lwi
   {
      //printf("Header[%d]=%s:\n", i, TxParseBuff.Header[i]);
      sprintf(TxBuff1, "%s%s:", TxBuff1, TxParseBuff.Header[i]);
      TxBuff1Cnt += strlen(TxParseBuff.Header[i])+1;
      //printf("Value [%d]=%s,\n", i, TxParseBuff.Value[i]);
      if(i < (TxParseBuff.Count - 1))
         sprintf(TxBuff1, "%s%s,", TxBuff1, TxParseBuff.Value[i]);
      else
         sprintf(TxBuff1, "%s%s}", TxBuff1, TxParseBuff.Value[i]);
      TxBuff1Cnt += strlen(TxParseBuff.Value[i])+1;
   }
   //TxBuff1Cnt = strlen(TxBuff1);

   printf("***************************************************\r\n");
   if(TxBuff1Cnt > 0)
   {
   	 //UartTx1();
		 scnt1 = 0; scnt2 = 0;
		 while (scnt2 < TxBuff1Cnt)
		 {
		  scnt1 = write(fd, (TxBuff1 + scnt2), TxBuff1Cnt);
			scnt2 += scnt1;
		 }
   }
   printf("Length=%d-%d, String=%s\n", TxBuff1Cnt, strlen(TxBuff1), TxBuff1);
   TxBuff1Cnt = 0;
   memset(TxBuff1, 0x00, BUFSIZE);
   memset((uint8_t *) &TxParseBuff, 0x00, sizeof(ParseMsg));
   memset((uint8_t *) &RxParseBuff, 0x00, sizeof(ParseMsg));
   printf("***************************************************\r\n");
}

void UartRx1(int	fd)
{
   uint16_t i;
   int      rxlength, rxidx;
   char     rxdata;
	
   rxlength = read(fd, RecvBuf, BUFSIZE);	// RecvBuf:파일을 읽어 들일 버퍼, BUFSIZE:퍼버의 크기, rxlength > 0 : 정상적으로 실행되었다면 읽어들인 바이트 수( -1 : 실패)

   if( rxlength <= BUFSIZE )
   {
      rxidx = 0;
      while(rxidx < rxlength)
      {
         switch(RxState1)
         {
            case 0:
               if(RecvBuf[rxidx++] == '{')
               {
                  BlankCnt = 1;
                  RxState1 = 1;
               }
               break;

            case 1:
               rxdata = RecvBuf[rxidx++];
               if(rxdata == '}')
               {
                  BlankCnt--;
                  if(BlankCnt == 0)
                  {
                     RxState1 = 0;
                     RxFlag1 = 1;
                     break;
                  }
               }
               else if(rxdata == '{')
               {
                  BlankCnt++;
               }
               

               RxBuff1[RxBuff1Cnt++] = rxdata;
               if(RxBuff1Cnt >= BUFSIZE)
               {
                  RxState1 = 0;
                  RxBuff1Cnt = 0;
                  for(i = 0;  i < BUFSIZE;  i++)
                     RxBuff1[i] = 0;
               }
               break;

            default:
               break;
         }
      }
   }
}

void UartTx2(int	fd)
{
	int scnt1 = 0, scnt2 = 0;

	while (scnt2 < TxBuff2Cnt)
	{
		scnt1 = write(fd, (TxBuff2 + scnt2), TxBuff2Cnt);
		scnt2 += scnt1;
	}
}

void CheckStatusN(void)
{
   int   i, ch, idx, ssidx;

   for(i = 0;  i < MAX_CH;  i++)
   {
      ch = 1;
      if(ValidADC[i] == 0 || ValidADC[i] == 0xFF)
      {
         ch = ValidADC[i];
      }
      else if((AdcInfoInt[i].Min != 0 || AdcInfoInt[i].Max != 0) && AdcInfoInt[i].Min <= AdcInfoInt[i].Max)
      {
         if((AdcInfoInt[i].Max) < ADC_Value[i]) ADC_Value[i] = AdcInfoInt[i].Max;

         if((AdcInfoInt[i].Min) > ADC_Value[i] || (AdcInfoInt[i].Max) < ADC_Value[i])  ch = 0;
      }

      if(strcmp(AdcInfoInt[i].Status, "\"chk\"") == 0)   SStatus[i] = 8;   // 점검중
      else if(ch == 1)                                   SStatus[i] = 0;   // 정상
      else if(ch == 0xFF)                                SStatus[i] = 2;   // 통신불량
      else                                               SStatus[i] = 1;   // 비정상

      SensorStatus[i] = 0;
      if( strcmp(AdcInfoInt[i].Status, "\"use\"") == 0 && ADC_Value[i] >= (AdcInfoInt[i].Ref))
         SensorStatus[i] = 1;
   }

   for(i = 0;  i < MAX_CH;  i++)
   {
      idx = 1;
      //if(strcmp(AdcInfo[i].Facility,  "\"null\"") == 0 || strcmp(AdcInfo[i].Facility,  "\"\"") == 0) idx = 0;
      //if(strcmp(AdcInfo[i].PFacility, "\"null\"") == 0 || strcmp(AdcInfo[i].PFacility, "\"\"") == 0) idx = 0;
      //if(AdcInfo[i].Facility[1] != 'E')         idx = 0;
      //if(AdcInfo[i].PFacility[1] == 'E')        idx = 0;
      //if(strcmp(AdcInfo[i].Type, "\"A\"") != 0) idx = 0;

      if(idx == 1)
      {
         if(SensorStatus[i] == 1 && ValidADC[i] == 1 && SStatus[i] == 0)   OPStatus[i] = 1;
         else                                                              OPStatus[i] = 0;
      }
      else
         OPStatus[i] = 0;

      BSStatus[i] = 0xFF;     // 해당없음
      if(idx == 1)
      {  // 시설코드 & 방지코드가 정상
         ssidx = 0;
         for(idx = 0;  idx < MAX_SS;  idx++)
         {
            if(strcmp(tempSmoke[idx], "null") == 0)
               continue;

            for(ch = 0;  ch < MAX_CH;  ch++)
            {
               if((AdcInfoInt[ch].Chimney & (1 << idx)) == 0)
                  continue;

               if(strcmp(AdcInfoInt[ch].Facility,  "\"null\"") == 0 || strcmp(AdcInfoInt[ch].Facility,  "\"\"") == 0)
                  continue;

               if(strcmp(AdcInfoInt[i].PFacility[idx],  AdcInfoInt[ch].Facility) == 0)
               {
                  ssidx = 1;
                  break;
               }
            }

            if(ssidx == 1) break;
         }

         if(ssidx == 1)
         {
            if(SStatus[i] > 0)
               BSStatus[i] = 1;     // 정상
            else
            {
               if(ADC_Value[i] < (AdcInfoInt[i].Ref))
                  BSStatus[i] = 1;  // 정상
               else
               {
                  if(SStatus[ch] > 0)                             idx = 1;  // 정상
                  else if(ADC_Value[ch] < (AdcInfoInt[ch].Ref))   idx = 0;  // 비정상
                  else                                            idx = 1;  // 정상
                  BSStatus[i] = idx;
               }
            }
         }
      }
   }   

   #if 0  // Testing Item 3.3
   pre_make_data();
   printf("======================================================================================================\n");
   printf("5초 데이타 수집\n");
   printf("------------------------------------------------------------------------------------------------------\n");
   for(i = 0;  i < MAX_CH;  i++)
   {
      if(CHInfo[i].CType > 0)
      {
         printf("CH[%02d] : ",   i);
         if(CHInfo[i].CType == 1)      printf("온도 : ");
         else if(CHInfo[i].CType == 2) printf("차압 : ");
         else if(CHInfo[i].CType == 3) printf(" pH  : ");
         else                          printf("전류 : ");

         if(SStatus[i] == 4)        ADC_Value[i] = 0;

         printf("최소=%05.1f  최대=%5.1f  기준=%5.1f -> 측정값=%6.2f -> ",    (double)AdcInfo[i].Min/10, 
                (double)AdcInfo[i].Max/10, (double)AdcInfo[i].Ref/10, (double)ADC_Value[i]/10);

         if(SStatus[i] == 0)        printf("상태 :   정상   ");
         else if(SStatus[i] == 1)   printf("상태 :  비정상  ");
         else if(SStatus[i] == 2)   printf("상태 : 통신단절 ");
         else if(SStatus[i] == 4)   printf("상태 : 전원단절 ");
         else if(SStatus[i] == 8)   printf("상태 :  점검중  ");

         if(OPStatus[i] == 0)       printf(": 가동여부 : 미가동\n");
         else if(OPStatus[i] == 1)  printf(": 가동여부 : 가동중\n");
      }
   }
   #endif

   #if 0  // Testing Item 3.4.2 & 3.4.3
   {
      int   ncntr, abcntr, nsum, tsum, avg, abindex, state, operation, value;
      int   navg, tavg;

      for(i = 0;  i < 60;  i++)
      {
         Rep5Sec[i].Status[7].State = 0;
         Rep5Sec[i].Status[7].Value = 200;
      }

      for(i = 20;  i < 30;  i++)
      {
         Rep5Sec[i].Status[7].State = 4;
         Rep5Sec[i].Status[7].Value = 0;
      }

      for(i = 30;  i < 60;  i++)
      {
         Rep5Sec[i].Status[7].State = 1;
         Rep5Sec[i].Status[7].Value = 20;
      }

      pre_make_data();
      printf("===================================================\n");
      for(i = 0;  i < 60;  i++)
      {
         value = Rep5Sec[i].Status[7].Value;
         if(Rep5Sec[i].Status[7].State == 0)       printf("상태 :   정상   , 측정값=%6.2f\n", (double)value/10);
         else if(Rep5Sec[i].Status[7].State == 1)  printf("상태 :  비정상  , 측정값=%6.2f\n", (double)value/10);
         else if(Rep5Sec[i].Status[7].State == 2)  printf("상태 : 통신불량 , 측정값=%6.2f\n", (double)value/10);
         else if(Rep5Sec[i].Status[7].State == 4)  printf("상태 : 전원단절 , 측정값=%6.2f\n", (double)value/10);
         else if(Rep5Sec[i].Status[7].State == 8)  printf("상태 :  점검중  , 측정값=%6.2f\n", (double)value/10);
      }
      printf("---------------------------------------------------\n");
      printf("5분 데이타 수집\n");
      printf("---------------------------------------------------\n");
      for(i = 0;  i < MAX_CH;  i++)
      {
         if(CHInfo[i].CType > 0)
         {
            printf("CH[%02d] : ",   i);
            if(CHInfo[i].CType == 1)      printf("온도\n");
            else if(CHInfo[i].CType == 2) printf("차압\n");
            else if(CHInfo[i].CType == 3) printf(" pH\n");
            else                          printf("전류\n");
         }
      }
      printf("최소=%5.1f  최대=%5.1f  기준=%5.1f\n",   (double)AdcInfo[7].Min/10, (double)AdcInfo[7].Max/10, (double)AdcInfo[7].Ref/10);

   	for(ch = 0;  ch < MAX_CH;  ch++)
   	{
   		if(CHInfo[ch].CType == 0)
   		{ // ADC채널정보의 측정항목 (0:사용안함)
   			continue;
   		}

   		ncntr = 0;		// 5초자료가 정상인것의 갯수
   		abcntr = 0;	// 5초자료가 비정상 또는 점검중의 갯수
   		nsum = 0;
   		tsum = 0;
   		abindex = 0;	// 자료상 우선순위
   		for(i = 0;  i < 60;  i++)
   		{
   			tsum += Rep5Sec[i].Status[ch].Value;
   			if(Rep5Sec[i].Status[ch].State == 0)   { ncntr++;  nsum += Rep5Sec[i].Status[ch].Value; }			// ADC채널정보의 상태 (0:정상) 이면
   			else                                   { abcntr++; abindex |= Rep5Sec[i].Status[ch].State; }	// ADC채널정보의 상태 (8:점검중, 1:비정상범위) 이면
   		}

         if(ncntr == 0) navg = 0;
         else           navg = nsum/ncntr;
         tavg = tsum/60;
         printf(" 정상5초갯수  = %02d, 정상평균 = %6.2f\n",  ncntr, (double)navg/10);
         printf("비정상5초갯수 = %02d, 전체평균 = %6.2f\n", abcntr, (double)tavg/10);
   		if(ncntr >= abcntr)
   		{ // 정상인것의 갯수가 많으면
   			avg = nsum / ncntr;
   			state = 0;
   			if(CHInfo[ch].CType == 4 && avg >= (AdcInfo[ch].Ref))          operation = 1;
   			else if(CHInfo[ch].CType == 5 && avg >= (AdcInfo[ch].Ref))     operation = 1;
   			else                                                           operation = 0;
   			value = avg;
   		}
   		else
   		{
   			avg = tsum / 60;
   			if(abindex & 0x08)      state = 8;
   			else if(abindex & 0x04) state = 4;
   			else if(abindex & 0x02) state = 2;
   			else                    state = 1;

   			operation = 0;
   			value     = avg;
   		}
   	}

      if(state == 0)       printf("상태 :   정상   ");
      else if(state == 1)  printf("상태 :  비정상  ");
      else if(state == 2)  printf("상태 : 통신불량 ");
      else if(state == 4)  printf("상태 : 전원단절 ");
      else if(state == 8)  printf("상태 :  점검중  ");
      
      if(operation == 0)      printf(": 가동여부 : 미가동\n");
      else if(operation == 1) printf(": 가동여부 : 가동중\n");
   }
   #endif
}

void CheckStatus(void)
{
   int   i, ch, idx, ssidx;

   if(GW_Type >= 0x80)
   {
      CheckStatusN( );
      return;
   }

   for(i = 0;  i < MAX_CH;  i++)
   {
      ch = 1;
      if(ValidADC[i] == 0 || ValidADC[i] == 0xFF)
      {
         ch = ValidADC[i];
      }
      else if((AdcInfo[i].Min != 0 || AdcInfo[i].Max != 0) && AdcInfo[i].Min <= AdcInfo[i].Max)
      {
         if((AdcInfo[i].Max) < ADC_Value[i]) ADC_Value[i] = AdcInfo[i].Max;

         if((AdcInfo[i].Min) > ADC_Value[i] || (AdcInfo[i].Max) < ADC_Value[i])  ch = 0;
      }

      if(strcmp(AdcInfo[i].Status, "\"chk\"") == 0)   SStatus[i] = 8;   // 점검중
      else if(ch == 1)                                SStatus[i] = 0;   // 정상
      else if(ch == 0xFF)                             SStatus[i] = 2;   // 통신불량
      else                                            SStatus[i] = 1;   // 비정상

      SensorStatus[i] = 0;
      if( strcmp(AdcInfo[i].Status, "\"use\"") == 0 && ADC_Value[i] >= (AdcInfo[i].Ref))
         SensorStatus[i] = 1;
   }

   for(i = 0;  i < MAX_CH;  i++)
   {
      idx = 1;
      //if(strcmp(AdcInfo[i].Facility,  "\"null\"") == 0 || strcmp(AdcInfo[i].Facility,  "\"\"") == 0) idx = 0;
      //if(strcmp(AdcInfo[i].PFacility, "\"null\"") == 0 || strcmp(AdcInfo[i].PFacility, "\"\"") == 0) idx = 0;
      //if(AdcInfo[i].Facility[1] != 'E')         idx = 0;
      //if(AdcInfo[i].PFacility[1] == 'E')        idx = 0;
      //if(strcmp(AdcInfo[i].Type, "\"A\"") != 0) idx = 0;

      if(idx == 1)
      {
         if(SensorStatus[i] == 1 && ValidADC[i] == 1 && SStatus[i] == 0)   OPStatus[i] = 1;
         else                                                              OPStatus[i] = 0;
      }
      else
         OPStatus[i] = 0;

      BSStatus[i] = 0xFF;     // 해당없음
      if(idx == 1)
      {  // 시설코드 & 방지코드가 정상
         ssidx = 0;
         for(ch = 0;  ch < MAX_SS;  ch++)
         {
            if(LastCH[ch] < i)   ssidx++;
         
            if(LastCH[ch] == MAX_CH)   break;
         }

         idx = 0;
         for(ch = FirstCH[ssidx];  ch < LastCH[ssidx];  ch++)
         {
            if(strcmp(AdcInfo[ch].Facility,  "\"null\"") == 0 || strcmp(AdcInfo[ch].Facility,  "\"\"") == 0)
               continue;

            if(strcmp(AdcInfo[i].PFacility,  AdcInfo[ch].Facility) == 0)
            {
               idx = 1;
               break;
            }
         }

         if(idx == 1)
         {
            if(SStatus[i] > 0)
               BSStatus[i] = 1;     // 정상
            else
            {
               if(ADC_Value[i] < (AdcInfo[i].Ref))
                  BSStatus[i] = 1;  // 정상
               else
               {
                  if(SStatus[ch] > 0)                             idx = 1;  // 정상
                  else if(ADC_Value[ch] < (AdcInfo[ch].Ref))      idx = 0;  // 비정상
                  else                                            idx = 1;  // 정상
                  BSStatus[i] = idx;
               }
            }
         }
      }
   }   

   #if 0  // Testing Item 3.3
   pre_make_data();
   printf("======================================================================================================\n");
   printf("5초 데이타 수집\n");
   printf("------------------------------------------------------------------------------------------------------\n");
   for(i = 0;  i < MAX_CH;  i++)
   {
      if(CHInfo[i].CType > 0)
      {
         printf("CH[%02d] : ",   i);
         if(CHInfo[i].CType == 1)      printf("온도 : ");
         else if(CHInfo[i].CType == 2) printf("차압 : ");
         else if(CHInfo[i].CType == 3) printf(" pH  : ");
         else                          printf("전류 : ");

         if(SStatus[i] == 4)        ADC_Value[i] = 0;

         printf("최소=%05.1f  최대=%5.1f  기준=%5.1f -> 측정값=%6.2f -> ",    (double)AdcInfo[i].Min/10, 
                (double)AdcInfo[i].Max/10, (double)AdcInfo[i].Ref/10, (double)ADC_Value[i]/10);

         if(SStatus[i] == 0)        printf("상태 :   정상   ");
         else if(SStatus[i] == 1)   printf("상태 :  비정상  ");
         else if(SStatus[i] == 2)   printf("상태 : 통신단절 ");
         else if(SStatus[i] == 4)   printf("상태 : 전원단절 ");
         else if(SStatus[i] == 8)   printf("상태 :  점검중  ");

         if(OPStatus[i] == 0)       printf(": 가동여부 : 미가동\n");
         else if(OPStatus[i] == 1)  printf(": 가동여부 : 가동중\n");
      }
   }
   #endif

   #if 0  // Testing Item 3.4.2 & 3.4.3
   {
      int   ncntr, abcntr, nsum, tsum, avg, abindex, state, operation, value;
      int   navg, tavg;

      for(i = 0;  i < 60;  i++)
      {
         Rep5Sec[i].Status[7].State = 0;
         Rep5Sec[i].Status[7].Value = 200;
      }

      for(i = 20;  i < 30;  i++)
      {
         Rep5Sec[i].Status[7].State = 4;
         Rep5Sec[i].Status[7].Value = 0;
      }

      for(i = 30;  i < 60;  i++)
      {
         Rep5Sec[i].Status[7].State = 1;
         Rep5Sec[i].Status[7].Value = 20;
      }

      pre_make_data();
      printf("===================================================\n");
      for(i = 0;  i < 60;  i++)
      {
         value = Rep5Sec[i].Status[7].Value;
         if(Rep5Sec[i].Status[7].State == 0)       printf("상태 :   정상   , 측정값=%6.2f\n", (double)value/10);
         else if(Rep5Sec[i].Status[7].State == 1)  printf("상태 :  비정상  , 측정값=%6.2f\n", (double)value/10);
         else if(Rep5Sec[i].Status[7].State == 2)  printf("상태 : 통신불량 , 측정값=%6.2f\n", (double)value/10);
         else if(Rep5Sec[i].Status[7].State == 4)  printf("상태 : 전원단절 , 측정값=%6.2f\n", (double)value/10);
         else if(Rep5Sec[i].Status[7].State == 8)  printf("상태 :  점검중  , 측정값=%6.2f\n", (double)value/10);
      }
      printf("---------------------------------------------------\n");
      printf("5분 데이타 수집\n");
      printf("---------------------------------------------------\n");
      for(i = 0;  i < MAX_CH;  i++)
      {
         if(CHInfo[i].CType > 0)
         {
            printf("CH[%02d] : ",   i);
            if(CHInfo[i].CType == 1)      printf("온도\n");
            else if(CHInfo[i].CType == 2) printf("차압\n");
            else if(CHInfo[i].CType == 3) printf(" pH\n");
            else                          printf("전류\n");
         }
      }
      printf("최소=%5.1f  최대=%5.1f  기준=%5.1f\n",   (double)AdcInfo[7].Min/10, (double)AdcInfo[7].Max/10, (double)AdcInfo[7].Ref/10);

   	for(ch = 0;  ch < MAX_CH;  ch++)
   	{
   		if(CHInfo[ch].CType == 0)
   		{ // ADC채널정보의 측정항목 (0:사용안함)
   			continue;
   		}

   		ncntr = 0;		// 5초자료가 정상인것의 갯수
   		abcntr = 0;	// 5초자료가 비정상 또는 점검중의 갯수
   		nsum = 0;
   		tsum = 0;
   		abindex = 0;	// 자료상 우선순위
   		for(i = 0;  i < 60;  i++)
   		{
   			tsum += Rep5Sec[i].Status[ch].Value;
   			if(Rep5Sec[i].Status[ch].State == 0)   { ncntr++;  nsum += Rep5Sec[i].Status[ch].Value; }			// ADC채널정보의 상태 (0:정상) 이면
   			else                                   { abcntr++; abindex |= Rep5Sec[i].Status[ch].State; }	// ADC채널정보의 상태 (8:점검중, 1:비정상범위) 이면
   		}

         if(ncntr == 0) navg = 0;
         else           navg = nsum/ncntr;
         tavg = tsum/60;
         printf(" 정상5초갯수  = %02d, 정상평균 = %6.2f\n",  ncntr, (double)navg/10);
         printf("비정상5초갯수 = %02d, 전체평균 = %6.2f\n", abcntr, (double)tavg/10);
   		if(ncntr >= abcntr)
   		{ // 정상인것의 갯수가 많으면
   			avg = nsum / ncntr;
   			state = 0;
   			if(CHInfo[ch].CType == 4 && avg >= (AdcInfo[ch].Ref))          operation = 1;
   			else if(CHInfo[ch].CType == 5 && avg >= (AdcInfo[ch].Ref))     operation = 1;
   			else                                                           operation = 0;
   			value = avg;
   		}
   		else
   		{
   			avg = tsum / 60;
   			if(abindex & 0x08)      state = 8;
   			else if(abindex & 0x04) state = 4;
   			else if(abindex & 0x02) state = 2;
   			else                    state = 1;

   			operation = 0;
   			value     = avg;
   		}
   	}

      if(state == 0)       printf("상태 :   정상   ");
      else if(state == 1)  printf("상태 :  비정상  ");
      else if(state == 2)  printf("상태 : 통신불량 ");
      else if(state == 4)  printf("상태 : 전원단절 ");
      else if(state == 8)  printf("상태 :  점검중  ");
      
      if(operation == 0)      printf(": 가동여부 : 미가동\n");
      else if(operation == 1) printf(": 가동여부 : 가동중\n");
   }
   #endif
}

void Display_Item(int	fd, int item, int posx, int posy, char *itemstr, char *unitstr)
{
   int         i, ch, idx, count;
   char        ctemp[40];
   //struct tm   *lt_start;
   //time_t      ticks;

   if(LCDType == 0)
   {
      memset(TxBuff2, 0x00, 500);
      sprintf(TxBuff2, "R %d,%d,144,24,0,0,0,1\r", posx+48, posy);
      if(strcmp(AdcInfo[item].Facility, "\"null\"") != 0)
      {
         idx = 0;
         memset(ctemp, 0x00, 10);
         for(i = 0;  i < strlen(AdcInfo[item].Option);  i++)
         {
            if(isdigit((uint8_t)AdcInfo[item].Option[i])) ctemp[idx++] = AdcInfo[item].Option[i];
         }

         count = 0;
         if(idx > 0)
         {
            count = atoi(ctemp) % 100;
            if(AdcInfo[item].Facility[1] == 'P')         sprintf(TxBuff2, "%sf 방지,%d,%d\r", TxBuff2,  posx+48, posy);
            else if(AdcInfo[item].Facility[1] == 'E')    sprintf(TxBuff2, "%sf 배출,%d,%d\r", TxBuff2,  posx+48, posy);
            else if(AdcInfo[item].Facility[1] == 'F')    sprintf(TxBuff2, "%sf 송풍,%d,%d\r", TxBuff2,  posx+48, posy);
         }
      }
      if(count >= 10)   sprintf(TxBuff2, "%sf -%s%d,%d,%d\r", TxBuff2, itemstr, count, posx+96, posy);
      else              sprintf(TxBuff2, "%sf -%s%d,%d,%d\r", TxBuff2, itemstr, count, posx+96, posy);
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(fd);
      for(ch = 0;  ch < 50;  ch++);
      
      memset(TxBuff2, 0x00, 500);
      sprintf(TxBuff2, "%sR %d,%d,80,24,0,0,0,1\rf CH %d,%d,%d\r", TxBuff2, posx+280, posy, item, posx+280, posy);
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(fd);
      for(ch = 0;  ch < 50;  ch++);
      
      memset(TxBuff2, 0x00, 500);
      sprintf(TxBuff2, "R %d,%d,96,24,0,0,0,1\r", posx, posy+49);
      if(ValidADC[item] <= 1)
      {
         if(ADC_Value[item] < 0)          sprintf(ctemp, "-%d.%d", (abs(ADC_Value[item])/10), (abs(ADC_Value[item])%10));
         else if(ADC_Value[item] == 0)    sprintf(ctemp, "%d", ADC_Value[item]);
         else                             sprintf(ctemp, "%d.%d", (abs(ADC_Value[item])/10), (abs(ADC_Value[item])%10));
      }
      else                                sprintf(ctemp, "---");  // ValidADC = 0xFF, no equipment is connected
      count = posx + (6 - strlen(ctemp)) * 16;
      sprintf(TxBuff2, "%sf %s,%d,%d\r", TxBuff2, ctemp, count, posy+49);
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(fd);
      for(ch = 0;  ch < 50;  ch++);
      
      memset(TxBuff2, 0x00, 500);
      sprintf(TxBuff2, "%sR %d,%d,80,24,0,0,0,1\rf %s,%d,%d\r", TxBuff2, posx+110, posy+49, unitstr, posx+110, posy+49);
      sprintf(TxBuff2, "%sR %d,%d,96,24,0,0,0,1\r", TxBuff2, posx+198, posy+49);
      if(SStatus[item] == 8)        sprintf(TxBuff2, "%sf 점검중,%d,%d\r", TxBuff2, posx+210, posy+49);
      else if(SStatus[item] == 0)   sprintf(TxBuff2, "%sf 정상,%d,%d\r", TxBuff2, posx+222, posy+49);
      else if(SStatus[item] == 2)   sprintf(TxBuff2, "%sf 통신불량,%d,%d\r", TxBuff2, posx+198, posy+49);
      else                                               sprintf(TxBuff2, "%sf 비정상,%d,%d\r", TxBuff2, posx+210, posy+49);
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(fd);
      for(ch = 0;  ch < 50;  ch++);
      
      memset(TxBuff2, 0x00, 500);
      sprintf(TxBuff2, "%sR %d,%d,72,24,0,0,0,1\r", TxBuff2, posx+300, posy+49);
      if(SensorStatus[item] == 1 && ValidADC[item] == 1)    sprintf(TxBuff2, "%sf 가동,%d,%d\r", TxBuff2, posx+300, posy+49);
      else                                                  sprintf(TxBuff2, "%sf 미가동,%d,%d\r", TxBuff2, posx+300, posy+49);
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(fd);
      for(ch = 0;  ch < 50;  ch++);
      
      memset(TxBuff2, 0x00, 500);
      sprintf(TxBuff2, "%sR %d,%d,112,24,0,0,0,1\r", TxBuff2, posx+48, posy+98);
      if(strcmp(AdcInfo[item].Facility, "\"null\"") != 0)
      {
         memset(ctemp, 0x00, 40);
         strcpy(ctemp, &AdcInfo[item].Facility[1]);
         ctemp[strlen(ctemp) - 1] = 0x00;
         if(strcmp(AdcInfo[item].Type, "\"null\"") != 0) sprintf(TxBuff2, "%sf %s//%c,%d,%d\r", TxBuff2, ctemp, AdcInfo[item].Type[1], posx+48, posy+98);
         else                                            sprintf(TxBuff2, "%sf %s//,%d,%d\r", TxBuff2, ctemp, posx+48, posy+98);
      }
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(fd);
      for(ch = 0;  ch < 50;  ch++);

      //ticks = time(NULL) + TIMEGAP; // (KST)
      //lt_start = localtime(&ticks);
      //Rep5Min[(lt_start->tm_min%30)/5];
      
      if(BSStatus[item] == 0xFF)    sprintf(TxBuff2, "%sR %d,%d,96,24,0,0,0,1\rf 해당없음,%d,%d\r", TxBuff2, posx+250, posy+98, posx+250, posy+98);
      else if(BSStatus[item] == 8)  sprintf(TxBuff2, "%sR %d,%d,96,24,0,0,0,1\rf 비정상유예,%d,%d\r", TxBuff2, posx+238, posy+98, posx+235, posy+98);
      else if(BSStatus[item] == 9)  sprintf(TxBuff2, "%sR %d,%d,96,24,0,0,0,1\rf 비정상유예,%d,%d\r", TxBuff2, posx+238, posy+98, posx+235, posy+98);
      else if(BSStatus[item] == 0)  sprintf(TxBuff2, "%sR %d,%d,96,24,0,0,0,1\rf ----,%d,%d\r", TxBuff2, posx+250, posy+98, posx+250, posy+98);
      else                          sprintf(TxBuff2, "%sR %d,%d,96,24,0,0,0,1\rf 방지정상,%d,%d\r", TxBuff2, posx+250, posy+98, posx+250, posy+98);
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(fd);
      for(ch = 0;  ch < 50;  ch++);
   }
   else
   {
      ClearFrameBuffer(posx, posy, 380, 130, 0x0000);
      if(strcmp(AdcInfo[item].Facility, "\"null\"") != 0)
      {
         idx = 0;
         memset(ctemp, 0x00, 10);
         for(i = 0;  i < strlen(AdcInfo[item].Option);  i++)
         {
            if(isdigit((uint8_t)AdcInfo[item].Option[i])) ctemp[idx++] = AdcInfo[item].Option[i];
            //if(isalnum((uint8_t)AdcInfo[item].Option[i]))   ctemp[idx++] = AdcInfo[item].Option[i];
         }
      
         count = 0;
         if(idx > 0)
         {
            count = atoi(ctemp);
            //count = strtol(ctemp, NULL, 36);
            //printf("Sequence Code[%d] : %s -> %d\n", item, ctemp, count);
            if(AdcInfo[item].Facility[1] == 'P')         writeStringInFrameBuffer( posx+24, posy,  2);
            else if(AdcInfo[item].Facility[1] == 'E')    writeStringInFrameBuffer( posx+24, posy,  3);
            else if(AdcInfo[item].Facility[1] == 'F')    writeStringInFrameBuffer( posx+24, posy,  4);
         }
      }
      writeOneFontInFrameBuffer( posx+72, posy, '-');
      memset(TxBuff2, 0x00, 10);
      if(count > 99)    to_base36(count, TxBuff2, 2);
      else              sprintf(TxBuff2, "%d", count);
      writeASCStringInFrameBuffer( posx+136, posy, TxBuff2);

      if(strcmp(itemstr, "온도") == 0)        writeStringInFrameBuffer( posx+88, posy,  15);
      else if(strcmp(itemstr, "차압") == 0)   writeStringInFrameBuffer( posx+88, posy,  16);
      else if(strcmp(itemstr, "전류") == 0)   writeStringInFrameBuffer( posx+88, posy,  17);
      else
      {
         memset(TxBuff2, 0x00, 10);
         sprintf(TxBuff2, "pH");
         writeASCStringInFrameBuffer( posx+88, posy, TxBuff2);
      }

      memset(ctemp, 0x00, 10);
      memset(TxBuff2, 0x00, 10);
      if(item > 99)     to_base36(item, ctemp, 2);
      else              sprintf(ctemp, "%d", item);
      sprintf(TxBuff2, "CH %s", ctemp);
      writeASCStringInFrameBuffer( posx+280, posy, TxBuff2);
      
      memset(ctemp, 0x00, 32);
      if(ValidADC[item] <= 1)
      {
         if(ADC_Value[item] < 0)          sprintf(ctemp, "-%d.%d", (abs(ADC_Value[item])/10), (abs(ADC_Value[item])%10));
         else if(ADC_Value[item] == 0)    sprintf(ctemp, "%d", ADC_Value[item]);
         else                             sprintf(ctemp, "%d.%d", (abs(ADC_Value[item])/10), (abs(ADC_Value[item])%10));
      }
      else                                sprintf(ctemp, "---");  // ValidADC = 0xFF, no equipment is connected
      count = posx + (6 - strlen(ctemp)) * 16;
      writeASCStringInFrameBuffer( count, posy+49, ctemp);
      
      if(SStatus[item] == 8)        writeStringInFrameBuffer( posx+210, posy+49, 5);
      else if(SStatus[item] == 0)   writeStringInFrameBuffer( posx+222, posy+49, 6);
      else if(SStatus[item] == 2)   writeStringInFrameBuffer( posx+198, posy+49, 7);
      else                          writeStringInFrameBuffer( posx+210, posy+49, 8);
      
      if(SensorStatus[item] == 1 && ValidADC[item] == 1)    writeStringInFrameBuffer( posx+300, posy+49,  9);
      else                                                  writeStringInFrameBuffer( posx+300, posy+49, 10);
      
      if(strcmp(AdcInfo[item].Facility, "\"null\"") != 0)
      {
         memset(ctemp, 0x00, 40);
         strncpy(ctemp, &AdcInfo[item].Facility[1], 5);
         ctemp[5] = '/';
         if(strcmp(AdcInfo[item].Type, "\"null\"") != 0) ctemp[6] = AdcInfo[item].Type[1];
         else                                            ctemp[6] = ' ';
         writeASCStringInFrameBuffer( posx+24, posy+98, ctemp);
      }
      
      if(BSStatus[item] == 0xFF)    writeStringInFrameBuffer( posx+250, posy+98, 12);
      else if(BSStatus[item] == 8)  writeStringInFrameBuffer( posx+238, posy+98, 13);
      else if(BSStatus[item] == 9)  writeStringInFrameBuffer( posx+238, posy+98, 13);
      else if(BSStatus[item] == 0)
      { 
         memset(ctemp, 0x00, 40);
         ctemp[0] = '-';
         ctemp[1] = '-';
         ctemp[2] = '-';
         writeASCStringInFrameBuffer( posx+250, posy+98, ctemp); 
      }
      else                          writeStringInFrameBuffer( posx+250, posy+98, 14);
   }
}

void *uart1_process(void *argument)
{
	struct sigaction sa;
	int	uartfd;
	int scnt1, scnt2;
	char ucTemp;
	unsigned int uart1_state = 0;
	unsigned int i;
	char TxBuff[1024] = {0};
	char RxBuff[1024] = {0};
  int		rxlength, rxidx;
  char	rxdata;

	uartfd = open("/dev/ttyS1", O_RDWR | O_NOCTTY);
	if ( uartfd < 0 )
	{
   		printf("open serial port /dev/ttyS1 fail\n");
   		return;
	}
	
	/*get serial port parnms,save away */
	tcgetattr(uartfd, &newtios1);
	memcpy(&oldtios1, &newtios1, sizeof newtios1);
	/* configure new values */
	cfmakeraw(&newtios1); /*see man page */
	newtios1.c_iflag |=IGNPAR; /*ignore parity on input */
	newtios1.c_oflag &= ~(OPOST | ONLCR | OLCUC | OCRNL | ONOCR | ONLRET | OFILL); 
	newtios1.c_cflag = CS8 | CLOCAL | CREAD;
	newtios1.c_cc[VMIN]=1; /* block until 1 char received */
	newtios1.c_cc[VTIME]=0; /*no inter-character timer */
	/* 115200 bps */
	cfsetospeed(&newtios1, B115200);
	cfsetispeed(&newtios1, B115200);
	/* register cleanup stuff */
	atexit(reset_tty_atexit1);
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = reset_tty_handler1;
	sigaction(SIGHUP,&sa,NULL);
	sigaction(SIGINT,&sa,NULL);
	sigaction(SIGPIPE,&sa,NULL);
	sigaction(SIGTERM,&sa,NULL);
	/*apply modified termios */
	saved_uartfd1 = uartfd;
	tcflush(uartfd, TCIFLUSH);
	tcsetattr(uartfd, TCSADRAIN, &newtios1);
	
	RxFlag1 = 0;
	RxState1 = 0;
	TxBuff1Cnt = 0;
	RxBuff1Cnt = 0;
	memset(TxBuff1, 0x00, BUFSIZE);
	memset(RxBuff1, 0x00, BUFSIZE);
	
	while (1)
	{
		UartRx1(uartfd);
		if(RxFlag1 == 1)
		{
			RxFlag1 = 0;

         LCDOnFlag = 1;
         LCDOnTimer = 30;
			UartParse1();
			EvaluateRxData();
         if(LCDType == 0)  GetADCValue();
			
			if(ComType != 0xFF)  MakeTxData(uartfd);
			ComType = 0xFF;
			ChInfo = 0xFFFF;
		}
	}
}

void *uart2_process(void *argument)
{
   struct sigaction  sa;
   static int        DisplayIndex;

   int      uartfd;
   char     ucTemp;
   char     TxBuff[1024] = {0};
   int      i, j, posx, posy, idx, count;
   char     ctemp[40];
   int      display_fd = 0;
   char     recv_cmd;
   int      ret;

   if(LCDType == 0)
   {
      uartfd = open("/dev/ttyS2", O_RDWR | O_NOCTTY);
      if ( uartfd < 0 )
      {
         printf("open serial port /dev/ttyS2 fail\n");
         exit(1);
      }

      /*get serial port parnms,save away */
      tcgetattr(uartfd, &newtios2);
      memcpy(&oldtios2, &newtios2, sizeof newtios2);
      /* configure new values */
      cfmakeraw(&newtios2); /*see man page */
      newtios2.c_iflag |=IGNPAR; /*ignore parity on input */
      newtios2.c_oflag &= ~(OPOST | ONLCR | OLCUC | OCRNL | ONOCR | ONLRET | OFILL); 
      newtios2.c_cflag = CS8 | CLOCAL | CREAD;
      newtios2.c_cc[VMIN]=0; /* block until 1 char received */
      newtios2.c_cc[VTIME]=0; /*no inter-character timer */
      /* 115200 bps */
      cfsetospeed(&newtios2, B115200);
      cfsetispeed(&newtios2, B115200);
      /* register cleanup stuff */
      atexit(reset_tty_atexit2);
      memset(&sa, 0, sizeof sa);
      sa.sa_handler = reset_tty_handler2;
      sigaction(SIGHUP,&sa,NULL);
      sigaction(SIGINT,&sa,NULL);
      sigaction(SIGPIPE,&sa,NULL);
      sigaction(SIGTERM,&sa,NULL);
      /*apply modified termios */
      saved_uartfd2 = uartfd;
      tcflush(uartfd, TCIFLUSH);
      tcsetattr(uartfd, TCSADRAIN, &newtios2);
   }
	
   /* fifo open */
   if ((display_fd = open(DISPLAY_FIFO, O_RDONLY)) < 0)
   {
      printf("Display recive fifo for write open error:%d\n", errno);
      exit(1);
   }
   if((main_fifo_wfd = open(MAIN_FIFO, O_WRONLY)) < 0)
   {
      printf("Main Processing fifo for writing open error:%d\n", errno);
      exit(1);
   }

   if(LCDType == 0)
   {
      sleep(1);

      memset(TxBuff2, 0x00, 255);
     sprintf(TxBuff2,   "R 0,0,800,480,210,250,250,1\rR 2,102,796,376,0,0,0,1\rfc 0,0,0\r");
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(uartfd);
      //for(ch = 0; ch < 200; ch++);    // Time Delay
      usleep(100000);//sleep(0.1);//0.1sec

      memset(TxBuff2, 0x00, 500);
      sprintf(TxBuff2,   "L 2,2,797,2,0,0,0\rL 2,3,797,3,0,0,0\rL 2,102,797,102,0,0,0\rL 2,103,797,103,0,0,0\rL 2,104,797,104,0,0,0\rL 2,105,797,105,0,0,0\r");
      sprintf(TxBuff2, "%sL 2,290,797,290,255,255,0\rL 2,291,797,291,255,255,0\rL 2,476,797,476,0,0,0\rL 2,477,797,477,0,0,0\r", TxBuff2);
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(uartfd);
      //for(ch = 0; ch < 200; ch++);    // Time Delay
      usleep(100000);//sleep(0.1);//0.1sec

      memset(TxBuff2, 0x00, 500);
      sprintf(TxBuff2, "L 2,2,2,477,0,0,0\rL 3,2,3,477,0,0,0\rL 399,2,399,105,0,0,0\rL 400,2,400,105,0,0,0\rL 399,106,399,475,255,255,0\rL 400,106,400,475,255,255,0\rL 796,2,796,476,0,0,0\rL 797,2,797,477,0,0,0\r");
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(uartfd);
      //for(ch = 0; ch < 200; ch++);    // Time Delay
      usleep(100000);//sleep(0.1);//0.1sec

      memset(TxBuff2, 0x00, 500);
      ticks = time(NULL) + TIMEGAP;	// (KST)
      lt = localtime(&ticks);
      sprintf(TxBuff2,   "f 현재시간,20,22\rf %04d-%02d-%02d %02d:%02d:%02d,20,58\r", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min, lt->tm_sec);
      ComCode[strlen(ComCode)-1] = '\0';
      //sysprintf("Test Concode1=%s\n", ComCode);
      if((GW_Type & 0x7F) == 2)        sprintf(TxBuff2, "%sf 사업장코드,416,22\rf %sT,416,58\r", TxBuff2, &ComCode[1]);
      else if((GW_Type & 0x7F) == 1)   sprintf(TxBuff2, "%sf 사업장코드,416,22\rf %sD,416,58\r", TxBuff2, &ComCode[1]);
      else                             sprintf(TxBuff2, "%sf 사업장코드,416,22\rf %s ,416,58\r", TxBuff2, &ComCode[1]);
      //sprintf(TxBuff2, "%sf 사업장코드,416,22\rf %sD,416,58\r", TxBuff2, &ComCode[1]);
      ComCode[strlen(ComCode)] = '\"';
      //sysprintf("Test Concode2=%s\n", ComCode);
      if(ConnectionStatus == 1)  
      {
         if(LinkStatus == 1)     sprintf(TxBuff2, "%sf 통신상태,680,22\rfc 0,225,0\rf 정상,704,58\rfc 255,255,255\r", TxBuff2);
         else                    sprintf(TxBuff2, "%sf 통신상태,680,22\rfc 0,225,0\rf 연결중,692,58\rfc 255,255,255\r", TxBuff2);
      }
      else                       sprintf(TxBuff2, "%sf 통신상태,680,22\rfc 255,0,0\rf 비정상,692,58\rfc 255,255,255\r", TxBuff2);
      TxBuff2Cnt = strlen(TxBuff2);
      UartTx2(uartfd);
   }
   else
   {
      openFrameBufferDiver();
      ClearAllFrameBuffer(0);
      setColor(0xD7DF, 0xFFE0, 0x0000);
      writeStringInFrameBuffer( 20, 22,  0);
      writeStringInFrameBuffer(416, 22,  1);
      writeStringInFrameBuffer(680, 22, 11);

      memset(TxBuff2, 0x00, 32);
      ticks = time(NULL) + TIMEGAP; // (KST)
      lt = localtime(&ticks);
      sprintf(TxBuff2, "%04d-%02d-%02d %02d:%02d:%02d", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min, lt->tm_sec);
      writeASCStringInFrameBuffer( 20, 58, TxBuff2);
      memset(TxBuff2, 0x00, 32);
      if((GW_Type & 0x7F) == 2)        sprintf(TxBuff2, "%c%c%c%c%c%c%cA", ComCode[1], ComCode[2], ComCode[3], ComCode[4], ComCode[5], ComCode[6], ComCode[7]);
      else if((GW_Type & 0x7F) == 1)   sprintf(TxBuff2, "%c%c%c%c%c%c%cD", ComCode[1], ComCode[2], ComCode[3], ComCode[4], ComCode[5], ComCode[6], ComCode[7]);
      else                             sprintf(TxBuff2, "%c%c%c%c%c%c%c ", ComCode[1], ComCode[2], ComCode[3], ComCode[4], ComCode[5], ComCode[6], ComCode[7]);
      //sprintf(TxBuff2, "%c%c%c%c%c%c%cD", ComCode[1], ComCode[2], ComCode[3], ComCode[4], ComCode[5], ComCode[6], ComCode[7]);
      writeASCStringInFrameBuffer(416, 58, TxBuff2);

      if(ConnectionStatus == 1)  
      {
         if(LinkStatus == 1)
         {
            setColor(0xD7DF, 0xFFE0, 0x07E0);
            writeStringInFrameBuffer( 704, 58,  6);
         }
         else
         {
            setColor(0xD7DF, 0xFFE0, 0x07E0);
            writeStringInFrameBuffer( 704, 58,  18);
         }
      }
      else
      {
         setColor(0xD7DF, 0xFFE0, 0xF800);
         writeStringInFrameBuffer( 704, 58,  8);
      }
   }

   DisplayIndex = 0;
   while (1)
   {
      ret = read(display_fd, &recv_cmd, 1);
      if(ret < 0) 
         continue;

      if(LCDType == 0)
      {
         if(DisplayIndex == 0)
         {
            memset(TxBuff2, 0x00, 500);
            ticks = time(NULL) + TIMEGAP;	// (KST)
            lt = localtime(&ticks);
            sprintf(TxBuff2, "fc 0,0,0\rR 20,58,306,24,210,250,250,1\rf %04d-%02d-%02d %02d:%02d:%02d,20,58\r", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min, lt->tm_sec);
            TxBuff2Cnt = strlen(TxBuff2);
            UartTx2(uartfd);
            for(i = 0;  i < 50;  i++);
            DisplayIndex = 1;
            continue;
         }
         else
         {
            memset(TxBuff2, 0x00, 500);
            memset(ctemp, 0x00, 40);
            strcpy(ctemp, &ComCode[1]);
            ctemp[strlen(ctemp) - 1] = 0x00;
            sprintf(TxBuff2, "%sR 416,58,160,24,210,250,250,1\rf %sD,416,58\r", TxBuff2, ctemp);
            if(ConnectionStatus == 1)
            {
               if(LinkStatus == 1)     sprintf(TxBuff2, "%sR 692,58,72,24,210,250,250,1\rfc 0,225,0\rf 정상,704,58\rfc 255,255,255\r", TxBuff2);
               else                    sprintf(TxBuff2, "%sR 692,58,72,24,210,250,250,1\rfc 0,225,0\rf 연결중,692,58\rfc 255,255,255\r", TxBuff2);
            }
            else                       sprintf(TxBuff2, "%sR 692,58,72,24,210,250,250,1\rfc 255,0,0\rf 비정상,692,58\rfc 255,255,255\r", TxBuff2);
            TxBuff2Cnt = strlen(TxBuff2);
            UartTx2(uartfd);
            for(i = 0;  i < 50;  i++);
            DisplayIndex = 0;
         }
      }
      else
      {
         setColor(0xD7DF, 0xFFE0, 0x0000);
         //(Timer500ms >= 4)  ClearAllFrameBuffer(0);

         writeStringInFrameBuffer( 20, 22,  0);
         writeStringInFrameBuffer(416, 22,  1);
         writeStringInFrameBuffer(680, 22, 11);

         memset(TxBuff2, 0x00, 32);
         ticks = time(NULL) + TIMEGAP; // (KST)
         lt = localtime(&ticks);
         sprintf(TxBuff2, "%04d-%02d-%02d %02d:%02d:%02d", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min, lt->tm_sec);
         writeASCStringInFrameBuffer( 20, 58, TxBuff2);

         memset(TxBuff2, 0x00, 32);
         if((GW_Type & 0x7F) == 2)        sprintf(TxBuff2, "%c%c%c%c%c%c%cA", ComCode[1], ComCode[2], ComCode[3], ComCode[4], ComCode[5], ComCode[6], ComCode[7]);
         else if((GW_Type & 0x7F) == 1)   sprintf(TxBuff2, "%c%c%c%c%c%c%cD", ComCode[1], ComCode[2], ComCode[3], ComCode[4], ComCode[5], ComCode[6], ComCode[7]);
         else                             sprintf(TxBuff2, "%c%c%c%c%c%c%c ", ComCode[1], ComCode[2], ComCode[3], ComCode[4], ComCode[5], ComCode[6], ComCode[7]);
         writeASCStringInFrameBuffer(416, 58, TxBuff2);

         ClearFrameBuffer(704, 58, 72, 24, 0xD7DF);
         if(ConnectionStatus == 1)  
         {
            if(LinkStatus == 1)
            {
               setColor(0xD7DF, 0xFFE0, 0x07E0);
               writeStringInFrameBuffer( 704, 58,  6);
            }
            else
            {
               setColor(0xD7DF, 0xFFE0, 0x07E0);
               writeStringInFrameBuffer( 704, 58,  18);
            }
         }
         else
         {
            setColor(0xD7DF, 0xFFE0, 0xF800);
            writeStringInFrameBuffer( 704, 58,  8);
         }
         setColor(0x0000, 0xFFE0, 0xFFFF);
      }

      if(LCDOnFlag == 0)
      {
         if(LCDType == 0)
         {
            memset(TxBuff2, 0x00, 500);
            sprintf(TxBuff2, "l -\r", ctemp);
            TxBuff2Cnt = strlen(TxBuff2);
            UartTx2(uartfd);
         }
         else
            system("echo 0 > /sys/class/gpio/gpio173/value");
      }
      else
      {
         if(LCDType == 0)
         {
            memset(TxBuff2, 0x00, 500);
            sprintf(TxBuff2, "l +\r", ctemp);
            TxBuff2Cnt = strlen(TxBuff2);
            UartTx2(uartfd);
         }
         else
            system("echo 1 > /sys/class/gpio/gpio173/value");
      }

      Timer500ms++;
      if((Timer500ms >= 5 && LCDType == 0) || (Timer500ms >= 10 && LCDType == 1))
      {	// 5sec마다
         Timer500ms = 0;
         if(LCDType == 0)  GetADCValue();
         CheckStatus();

         posx = 0;
         for(i = 0;  i < MAX_CH;  i++)
         {
            #if 0
            idx = 0;
            memset(ctemp, 0x00, 10);
            for(j = 0;  j < strlen(AdcInfo[i].Option);  j++)
            {
               if(isdigit((uint8_t)AdcInfo[i].Option[j])) ctemp[idx++] = AdcInfo[i].Option[j];
            }

            count = 0;
            if(idx > 0)
               count = atoi(ctemp) % 100;

            memset(ctemp, 0x00, 40);
            strcpy(ctemp, AdcInfo[i].Type);
            if(strcmp(ctemp, "\"null\"") != 0 && count != 99)  posx++;
            #else
            memset(ctemp, 0x00, 40);
            strcpy(ctemp, AdcInfo[i].Type);
            if(strcmp(ctemp, "\"null\"") != 0) posx++;
            #endif
         }

         if(posx%4)
         {
            if(++CurCIdx >= (posx/4+1)) CurCIdx = 0;
         }
         else
         {
            if(++CurCIdx >= (posx/4))  CurCIdx = 0;
         }
         
         posx = 0;
         CurCur1 = 0xFFFF;
         CurCur2 = 0xFFFF;
         CurCur3 = 0xFFFF;
         CurCur4 = 0xFFFF;
         for(i = 0;  i < MAX_CH;  i++)
         {
            #if 0
            idx = 0;
            memset(ctemp, 0x00, 10);
            for(j = 0;  j < strlen(AdcInfo[i].Option);  j++)
            {
               if(isdigit((uint8_t)AdcInfo[i].Option[j])) ctemp[idx++] = AdcInfo[i].Option[j];
            }

            count = 0;
            if(idx > 0)
               count = atoi(ctemp) % 100;

            memset(ctemp, 0x00, 40);
            strcpy(ctemp, AdcInfo[i].Type);
            if(strcmp(ctemp, "\"null\"") != 0 && count != 99)
            {
               if(posx == (CurCIdx*4))    CurCur1 = i;
               if(posx == (CurCIdx*4+1))  CurCur2 = i;
               if(posx == (CurCIdx*4+2))  CurCur3 = i;
               if(posx == (CurCIdx*4+3))  CurCur4 = i;
               posx++;
            }
            #else
            memset(ctemp, 0x00, 40);
            strcpy(ctemp, AdcInfo[i].Type);
            if(strcmp(ctemp, "\"null\"") != 0)
            {
               if(posx == (CurCIdx*4))    CurCur1 = i;
               if(posx == (CurCIdx*4+1))  CurCur2 = i;
               if(posx == (CurCIdx*4+2))  CurCur3 = i;
               if(posx == (CurCIdx*4+3))  CurCur4 = i;
               posx++;
            }
            #endif
         }

         posx = 14;
         posy = 136;
         if(CurCur1 != 0xFFFF && strcmp(AdcInfo[CurCur1].Type, "\"null\"") != 0)
         {
            memset(ctemp, 0x00, 40);
            if(strcmp(AdcInfo[CurCur1].Type, "\"T\"") == 0 || strcmp(AdcInfo[CurCur1].Type, "\"t\"") == 0)
               Display_Item(uartfd, CurCur1, posx, posy, "온도", " ");
            else if(strcmp(AdcInfo[CurCur1].Type, "\"D\"") == 0 || strcmp(AdcInfo[CurCur1].Type, "\"d\"") == 0)
               Display_Item(uartfd, CurCur1, posx, posy, "차압", "mmH2O");
            else if(strcmp(AdcInfo[CurCur1].Type, "\"H\"") == 0 || strcmp(AdcInfo[CurCur1].Type, "\"h\"") == 0)
               Display_Item(uartfd, CurCur1, posx, posy, "pH", " ");
            else
               Display_Item(uartfd, CurCur1, posx, posy, "전류", "A");
         }
         else 
         {
            if(LCDType == 0)
            {
               memset(TxBuff2, 0x00, 500);
               sprintf(TxBuff2, "R %d,%d,380,130,0,0,0,1\r", posx, posy);
               TxBuff2Cnt = strlen(TxBuff2);
               UartTx2(uartfd);
            }
            else
               ClearFrameBuffer(posx, posy, 380, 130, 0x0000);
         }

         posx = 411;
         posy = 136;
         if(CurCur2 != 0xFFFF && strcmp(AdcInfo[CurCur2].Type, "\"null\"") != 0)
         {
            memset(ctemp, 0x00, 40);
            if(strcmp(AdcInfo[CurCur2].Type, "\"T\"") == 0 || strcmp(AdcInfo[CurCur2].Type, "\"t\"") == 0)
               Display_Item(uartfd, CurCur2, posx, posy, "온도", " ");
            else if(strcmp(AdcInfo[CurCur2].Type, "\"D\"") == 0 || strcmp(AdcInfo[CurCur2].Type, "\"d\"") == 0)
               Display_Item(uartfd, CurCur2, posx, posy, "차압", "mmH2O");
            else if(strcmp(AdcInfo[CurCur2].Type, "\"H\"") == 0 || strcmp(AdcInfo[CurCur2].Type, "\"h\"") == 0)
               Display_Item(uartfd, CurCur2, posx, posy, "pH", " ");
            else
               Display_Item(uartfd, CurCur2, posx, posy, "전류", "A");
         }
         else 
         {
            if(LCDType == 0)
            {
               memset(TxBuff2, 0x00, 500);
               sprintf(TxBuff2, "R %d,%d,380,130,0,0,0,1\r", posx, posy);
               TxBuff2Cnt = strlen(TxBuff2);
               UartTx2(uartfd);
            }
            else
               ClearFrameBuffer(posx, posy, 380, 130, 0x0000);
         }

         posx = 14;
         posy = 322;
         if(CurCur3 != 0xFFFF && strcmp(AdcInfo[CurCur3].Type, "\"null\"") != 0)
         {
            memset(ctemp, 0x00, 40);
            if(strcmp(AdcInfo[CurCur3].Type, "\"T\"") == 0 || strcmp(AdcInfo[CurCur3].Type, "\"t\"") == 0)
               Display_Item(uartfd, CurCur3, posx, posy, "온도", " ");
            else if(strcmp(AdcInfo[CurCur3].Type, "\"D\"") == 0 || strcmp(AdcInfo[CurCur3].Type, "\"d\"") == 0)
               Display_Item(uartfd, CurCur3, posx, posy, "차압", "mmH2O");
            else if(strcmp(AdcInfo[CurCur3].Type, "\"H\"") == 0 || strcmp(AdcInfo[CurCur3].Type, "\"h\"") == 0)
               Display_Item(uartfd, CurCur3, posx, posy, "pH", " ");
            else
               Display_Item(uartfd, CurCur3, posx, posy, "전류", "A");
         }
         else 
         {
            if(LCDType == 0)
            {
               memset(TxBuff2, 0x00, 500);
               sprintf(TxBuff2, "R %d,%d,380,130,0,0,0,1\r", posx, posy);
               TxBuff2Cnt = strlen(TxBuff2);
               UartTx2(uartfd);
            }
            else
               ClearFrameBuffer(posx, posy, 380, 130, 0x0000);
         }
      
         posx = 411;
         posy = 322;
         if(CurCur4 != 0xFFFF && strcmp(AdcInfo[CurCur4].Type, "\"null\"") != 0)
         {
            memset(ctemp, 0x00, 40);
            if(strcmp(AdcInfo[CurCur4].Type, "\"T\"") == 0 || strcmp(AdcInfo[CurCur4].Type, "\"t\"") == 0)
               Display_Item(uartfd, CurCur4, posx, posy, "온도", " ");
            else if(strcmp(AdcInfo[CurCur4].Type, "\"D\"") == 0 || strcmp(AdcInfo[CurCur4].Type, "\"d\"") == 0)
               Display_Item(uartfd, CurCur4, posx, posy, "차압", "mmH2O");
            else if(strcmp(AdcInfo[CurCur4].Type, "\"H\"") == 0 || strcmp(AdcInfo[CurCur4].Type, "\"h\"") == 0)
               Display_Item(uartfd, CurCur4, posx, posy, "pH", " ");
            else
               Display_Item(uartfd, CurCur4, posx, posy, "전류", "A");
         }
         else 
         {
            if(LCDType == 0)
            {
               memset(TxBuff2, 0x00, 500);
               sprintf(TxBuff2, "R %d,%d,380,130,0,0,0,1\r", posx, posy);
               TxBuff2Cnt = strlen(TxBuff2);
               UartTx2(uartfd);
            }
            else
               ClearFrameBuffer(posx, posy, 380, 130, 0x0000);
         }
		}
	}
}

//struct fb_var_screeninfo vinfo;

#ifdef RS485_2ND
void *uart4_process(void *argument)
{
   struct sigaction     sa;
   struct serial_rs485  rs485conf;
   struct timeval       timeout;

   int      uartfd;
   char     ucChksum;
   int      rs485_fd = 0;
   char     recv_cmd;
   int      rs485_id;
   int      ret;
   int      i;
   int      rxlength = 0;
   char     rxdata;
   char     RxBuff[100];

   fd_set   readfds;

   uartfd = open("/dev/ttyS4", O_RDWR | O_NOCTTY);
   if ( uartfd < 0 )
   {
      printf("open serial port /dev/ttyS4 fail\n");
      exit(1);
   }

   /*get serial port parnms,save away */
   tcgetattr(uartfd, &newtios4);
   memcpy(&oldtios4, &newtios4, sizeof newtios4);
   /* configure new values */
   cfmakeraw(&newtios4); /*see man page */
   newtios4.c_iflag |=IGNPAR; /*ignore parity on input */
   newtios4.c_oflag &= ~(OPOST | ONLCR | OLCUC | OCRNL | ONOCR | ONLRET | OFILL); 
   newtios4.c_cflag = CS8 | CLOCAL | CREAD;
   newtios4.c_cc[VMIN]=0; /* block until 1 char received */
   newtios4.c_cc[VTIME]=0; /*no inter-character timer */
   /* 57600 bps */
   cfsetospeed(&newtios4, B57600);
   cfsetispeed(&newtios4, B57600);
   /* register cleanup stuff */
   atexit(reset_tty_atexit4);
   memset(&sa, 0, sizeof sa);
   sa.sa_handler = reset_tty_handler4;
   sigaction(SIGHUP,&sa,NULL);
   sigaction(SIGINT,&sa,NULL);
   sigaction(SIGPIPE,&sa,NULL);
   sigaction(SIGTERM,&sa,NULL);
   /*apply modified termios */
   saved_uartfd4 = uartfd;
   tcflush(uartfd, TCIFLUSH);
   tcsetattr(uartfd, TCSADRAIN, &newtios4);

   /* fifo open */
   if ((rs485_fd = open(RS485_2_FIFO, O_RDONLY)) < 0)
   {
      printf("RS485 recive fifo for write open error:%d\n", errno);
      exit(1);
   }

   /* Enable RS485 mode: */
   rs485conf.flags |= SER_RS485_ENABLED;

   /* Set logical level for RTS pin equal to 1 when sending: */
   rs485conf.flags |= SER_RS485_RTS_ON_SEND;
   /* Set logical level for RTS pin equal to 0 after sending: */
   rs485conf.flags &= ~(SER_RS485_RTS_AFTER_SEND);

   /* Set this flag if you want to receive data even while sending data */
   rs485conf.flags &= ~SER_RS485_RX_DURING_TX;
   
   if (ioctl (uartfd, TIOCSRS485, &rs485conf) < 0) {
      printf("RS-485 Configuration of /dev/ttyS4 fail\n");
      exit(1);
   }
	
	RxFlag4 = 0;
	RxState4 = 0;

   rs485_id = INI_485_ID - LCDType;
   printf("RS-485 #2 is Activated\n");
	while (1)
	{
      int  tx485_id;

      ret = read(rs485_fd, &recv_cmd, 1);
      if(ret <= 0) 
         continue;

      TxBuff4Cnt = 0;
      memset(TxBuff4, 0x00, 100);
      TxBuff4[TxBuff4Cnt++] = 0x02;
      TxBuff4[TxBuff4Cnt++] = 0xF0 + rs485_id;
      TxBuff4[TxBuff4Cnt++] = 0x00;

      ucChksum = 0;
      for(i = 1;  i < TxBuff4Cnt;  i++)   ucChksum += TxBuff4[i];

      TxBuff4[TxBuff4Cnt++] = ucChksum;
      TxBuff4[TxBuff4Cnt++] = 0x03;

      //printf("Check ADC Board-%d\n", rs485_id);
      tx485_id = rs485_id;
		write(uartfd, TxBuff4, TxBuff4Cnt);
      if(++rs485_id > MAX_485_ID)   rs485_id = INI_485_ID - LCDType;

      timeout.tv_sec = 0;
      timeout.tv_usec = 40000;
      FD_ZERO(&readfds);
      FD_SET(uartfd, &readfds);

      if (select((uartfd + 1), &readfds, NULL, NULL, &timeout) < 0)
      {
         fprintf(stderr, "select error when command is received from cmd_fifo:%d\n", errno);
         continue;
      }

      if(FD_ISSET(uartfd, &readfds))
      {
         rxlength = 0;
         memset(RxBuff, 0x00, 100);
         rxlength = read(uartfd, RxBuff, 100);

         if(rxlength > 0)
         {
            #if 1
            printf("ADC Sensor #2 RX[%d] = ", rxlength);
            for(i = 0;  i < rxlength;  i++)
               printf("%2x ", (uint8_t)RxBuff[i]);
            printf("\n");
            #endif

            if(RxBuff[0] == 0x02 && RxBuff[1] == (0xF0+tx485_id) && RxBuff[2] <= 32)
               GetADCValueByIndex(tx485_id, (uint8_t *)&RxBuff[3], RxBuff[2]/2);
         }
      }
	}
}
#endif

void *uart6_process(void *argument)
{
   struct sigaction     sa;
   struct serial_rs485  rs485conf;
   struct timeval       timeout;

   int      uartfd;
   char     ucChksum;
   int      rs485_fd = 0;
   char     recv_cmd;
   int      rs485_id;
   int      ret;
   int      i;
   int      rxlength = 0;
   char     rxdata;
   char     RxBuff[100];

   fd_set   readfds;

   uartfd = open("/dev/ttyS6", O_RDWR | O_NOCTTY);
   if ( uartfd < 0 )
   {
      printf("open serial port /dev/ttyS6 fail\n");
      exit(1);
   }

   /*get serial port parnms,save away */
   tcgetattr(uartfd, &newtios6);
   memcpy(&oldtios6, &newtios6, sizeof newtios6);
   /* configure new values */
   cfmakeraw(&newtios6); /*see man page */
   newtios6.c_iflag |=IGNPAR; /*ignore parity on input */
   newtios6.c_oflag &= ~(OPOST | ONLCR | OLCUC | OCRNL | ONOCR | ONLRET | OFILL); 
   newtios6.c_cflag = CS8 | CLOCAL | CREAD;
   newtios6.c_cc[VMIN]=0; /* block until 1 char received */
   newtios6.c_cc[VTIME]=0; /*no inter-character timer */
   /* 57600 bps */
   cfsetospeed(&newtios6, B57600);
   cfsetispeed(&newtios6, B57600);
   /* register cleanup stuff */
   atexit(reset_tty_atexit6);
   memset(&sa, 0, sizeof sa);
   sa.sa_handler = reset_tty_handler6;
   sigaction(SIGHUP,&sa,NULL);
   sigaction(SIGINT,&sa,NULL);
   sigaction(SIGPIPE,&sa,NULL);
   sigaction(SIGTERM,&sa,NULL);
   /*apply modified termios */
   saved_uartfd6 = uartfd;
   tcflush(uartfd, TCIFLUSH);
   tcsetattr(uartfd, TCSADRAIN, &newtios6);

   /* fifo open */
   if ((rs485_fd = open(RS485_FIFO, O_RDONLY)) < 0)
   {
      printf("RS485 recive fifo for write open error:%d\n", errno);
      exit(1);
   }

   /* Enable RS485 mode: */
   rs485conf.flags |= SER_RS485_ENABLED;

   /* Set logical level for RTS pin equal to 1 when sending: */
   rs485conf.flags |= SER_RS485_RTS_ON_SEND;
   /* Set logical level for RTS pin equal to 0 after sending: */
   rs485conf.flags &= ~(SER_RS485_RTS_AFTER_SEND);

   /* Set this flag if you want to receive data even while sending data */
   rs485conf.flags &= ~SER_RS485_RX_DURING_TX;
   
   if (ioctl (uartfd, TIOCSRS485, &rs485conf) < 0) {
      printf("RS-485 Configuration of /dev/ttyS6 fail\n");
      exit(1);
   }
	
	RxFlag6 = 0;
	RxState6 = 0;

   #if 0	
   {
       int fbfd, fbsize, i, j;
       unsigned char *fbbuf;
    
       /* 프레임버퍼 드라이버 열기 */
       if ((fbfd = open("/dev/fb0", O_RDWR)) < 0) {
           exit(1);
       }
    
       /* 디스플레이 정보 얻기 */
       if (ioctl(fbfd, FBIOGET_VSCREENINFO, &vinfo)) {
           printf("Bad vscreeninfo ioctl\n");
           exit(2);
       }
    
       /* 프레임버퍼크기 =
          (X-resolution * Y-resolution * bytes per pixel) */
       fbsize = vinfo.xres*vinfo.yres*(vinfo.bits_per_pixel/8);

       printf("Resolution=%d x %d [%d]\n", vinfo.xres, vinfo.yres, vinfo.bits_per_pixel);    
       /* 매모리맵핑 */
       if ((fbbuf = mmap(0, fbsize, PROT_READ|PROT_WRITE,
                         MAP_SHARED, fbfd, 0)) == (void *) -1){
           printf("Memory map error\n");
           exit(3);
       }
    
       /* 화면 초기화 */
       for(i = 0;  i < (480*800*2);  i+=2)
       {
          if(i < 250000)      { *(fbbuf+i) = 0x1F; *(fbbuf+i+1) = 0x00; }
          else if(i < 500000) { *(fbbuf+i) = 0xE0; *(fbbuf+i+1) = 0x07; }
          else                { *(fbbuf+i) = 0x00; *(fbbuf+i+1) = 0xF8; }
          //*(fbbuf+i) = 0xF8;
          //*(fbbuf+i+1) = 0x00;
       }
       munmap(fbbuf, fbsize);
    
       close(fbfd);
   }
   #endif

   rs485_id = INI_485_ID - LCDType;
   printf("RS-485 is Activated\n");
	while (1)
	{
      int  tx485_id;

      ret = read(rs485_fd, &recv_cmd, 1);
      if(ret <= 0) 
         continue;

      TxBuff6Cnt = 0;
      memset(TxBuff6, 0x00, 100);
      TxBuff6[TxBuff6Cnt++] = 0x02;
      TxBuff6[TxBuff6Cnt++] = 0xF0 + rs485_id;
      TxBuff6[TxBuff6Cnt++] = 0x00;

      ucChksum = 0;
      for(i = 1;  i < TxBuff6Cnt;  i++)   ucChksum += TxBuff6[i];

      TxBuff6[TxBuff6Cnt++] = ucChksum;
      TxBuff6[TxBuff6Cnt++] = 0x03;
      TxBuff6[TxBuff6Cnt++] = 0x00;
      TxBuff6[TxBuff6Cnt++] = 0x00;
      TxBuff6[TxBuff6Cnt++] = 0x00;
      TxBuff6[TxBuff6Cnt++] = 0x00;
      TxBuff6[TxBuff6Cnt++] = 0x00;

      if(ADCCal == 1)   printf("Check ADC Board-%d\n", rs485_id);

      tx485_id = rs485_id;
		write(uartfd, TxBuff6, TxBuff6Cnt);
      if(++rs485_id > MAX_485_ID)   rs485_id = INI_485_ID - LCDType;

      timeout.tv_sec = 0;
      timeout.tv_usec = 40000;
      FD_ZERO(&readfds);
      FD_SET(uartfd, &readfds);

      if (select((uartfd + 1), &readfds, NULL, NULL, &timeout) < 0)
      {
         fprintf(stderr, "select error when command is received from cmd_fifo:%d\n", errno);
         continue;
      }

      memset(RxBuff, 0x00, 100);
      if(FD_ISSET(uartfd, &readfds))
      {
         rxlength = 0;
         //memset(RxBuff, 0x00, 100);
         rxlength = read(uartfd, RxBuff, 100);

         if(rxlength > 0)
         {
            if(ADCCal == 1)
            {
               printf("ADC Sensor RX[%d] = ", rxlength);
               for(i = 0;  i < rxlength;  i++)
                  printf("%2x ", (uint8_t)RxBuff[i]);
               printf("\n");
            }

            if(RxBuff[0] == 0x02 && RxBuff[1] == (0xF0+tx485_id) && RxBuff[2] <= 32)
               GetADCValueByIndex(tx485_id, (uint8_t *)&RxBuff[3], RxBuff[2]/2);
         }
         else
         {
            RxBuff[2] = 32;
            #ifndef NEW_ADC_SCHEME  // For 4 ~ 20mA Sensors
            RxBuff[3] = 0xFF;
            RxBuff[4] = 0x0F;
            RxBuff[5] = 0xFF;
            RxBuff[6] = 0x0F;
            #endif
            GetADCValueByIndex(tx485_id, (uint8_t *)&RxBuff[3], RxBuff[2]/2);
         }
      }
      else
      {
         RxBuff[2] = 32;
         #ifndef NEW_ADC_SCHEME  // For 4 ~ 20mA Sensors
         RxBuff[3] = 0xFF;
         RxBuff[4] = 0x0F;
         RxBuff[5] = 0xFF;
         RxBuff[6] = 0x0F;
         #endif
         GetADCValueByIndex(tx485_id, (uint8_t *)&RxBuff[3], RxBuff[2]/2);
      }
   }
}

void clean_process()
{
   struct tm   *lt_clean;
   time_t      ticks_clean;

   int  del_mon;
   char temp[64] = {0};

   printf("CLEANER:(RCVD):data_tm_mon_save = %d\n", data_tm_mon_save);
   // 3개월 이전 데이타 삭제
   del_mon = (data_tm_mon_save + 10);
   if ( del_mon > 12 )	del_mon -= 12;
   printf("CLEANER:del_mon = %d\n", del_mon);

   sprintf(temp, "/root/delfile.sh %02d", del_mon);
   printf("CLEANER:temp = %s\n", temp);
   system(temp);

   // 2개월 이전 데이타 삭제
   del_mon = (data_tm_mon_save + 11);
   if ( del_mon > 12 )	del_mon -= 12;
   printf("CLEANER:del_mon = %d\n", del_mon);

   sprintf(temp, "/root/delfile.sh %02d", del_mon);
   printf("CLEANER:temp = %s\n", temp);
   system(temp);
}

void clean_process2(time_t cticks)
{
   int         i;
   char        temp[64] = {0};
   struct tm   *lt_clean;
   time_t      ticks_clean;

   // Delete daily data of 35 ~ 60 days before
   for(i = 0;  i < 15;  i++)
   {
      ticks_clean = cticks - ((35+i) * 24 * 60 * 60);   // 35 days before
      lt_clean = localtime(&ticks_clean);

      printf("CLEANER:(RCVD):data_tm_day_save = %d/%d\n", lt_clean->tm_mon+1, lt_clean->tm_mday);
      sprintf(temp, "/root/delfile2.sh %02d %02d", lt_clean->tm_mon+1, lt_clean->tm_mday);
      system(temp);
   }
}

void make_daily_5mim(time_t	ticks, int idx)
{
   struct tm   *lt;

   uint16_t    dtotal;           // 일자료건수(TDAH건수 + TOFH건수)
   uint16_t    dtdah;            // TDAH건수
   uint16_t    dtofh;            // TOFH건수
   uint16_t    dcount;           // 항목수
   uint16_t    count[MAX_CH][5]; // 항목(채널)별 자료상태통계
   uint16_t    total[MAX_CH];
   uint16_t    dptr = 0;
   uint16_t    state = 0;
   uint16_t    ch, i, j, k;

   FILE        *fp = NULL;
   char        filename[64] = {0};
   char        temp[64] = {0};
   char        buff[16] = {0};
   char        *lines;
   char        *token;
	
   dtotal = 0;
   dtdah = 0;
   dtofh = 0;
   for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
   {
      for ( i = 0; i < 5; i++ )
         count[ch][i] = 0;
   }

   dptr = 0;
   lt = localtime(&ticks);
   for(dptr = 0;  dptr < 288;  dptr++)
   {
      sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], lt->tm_mon + 1, lt->tm_mday, dptr);
      fp = fopen(filename, "r");
      if ( fp != NULL )
      {
         lines = fgets(temp, 64, fp);  // 생성코드
         if (lines != NULL)
         {
            if ( temp[0] >= '0' && temp[0] <= '5' )      { dtdah++; dtotal++; }
            else if ( temp[0] >= 'A' && temp[0] <= 'F' ) { dtofh++; dtotal++; }
            //else                                         { dtotal++; }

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

   if(dtotal != 0 || dtdah != 0 || dtofh == 0)
   {
      //for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      //   printf("DAILY:daily5min[%d].Fcode = %s, .Icode = %c\n", ch, daily5min[ch].Fcode, daily5min[ch].Icode);
      //printf("DAILY:daily_total = %d, daily_tdah = %d, daily_tofh = %d\n", dtotal, dtdah, dtofh);
      
      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         total[ch] = 0;
         for ( i = 0; i < 5; i++ )
            total[ch] += count[ch][i];
      }
      
      //for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      //{
      //   printf("DAILY:count[%d][0] = %d, count[%d][1] = %d, count[%d][2] = %d, count[%d][3] = %d, count[%d][4] = %d, total[%d] = %d\n",
      //   ch, count[ch][0], ch, count[ch][1], ch, count[ch][2], ch, count[ch][3], ch, count[ch][4], ch, total[ch]);
      //}
      
      dcount = 0;
      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         if ( daily5min[ch].Fcode[0] == 'E' || daily5min[ch].Fcode[0] == 'F' || daily5min[ch].Fcode[0] == 'P' )
            dcount++;
      }
      //printf("DAILY:dcount = %d\n", dcount);
   }
				
   sprintf(filename, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[idx], lt->tm_mon + 1, lt->tm_mday);
   fp = fopen(filename, "w");
   if ( fp != NULL )
   {
      fputs("0\n", fp);	// 생성코드
      sprintf(temp, "%04d%02d%02d\n%3d\n%3d\n%3d\n%2d\n", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, dtotal, dtdah, dtofh, dcount);
      fputs(temp, fp);  // YYYYMMDD(마감기준일), 일자료건수, TDAH건수, TOFH건수, 항목수

      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         if ( daily5min[ch].Fcode[0] == 'E' || daily5min[ch].Fcode[0] == 'F' || daily5min[ch].Fcode[0] == 'P' )
         {
            memset(temp, 0, sizeof(temp));
            sprintf(temp, "%5s,%c,%3d,%3d,%3d,%3d,%3d", daily5min[ch].Fcode, daily5min[ch].Icode, count[ch][0], count[ch][1], count[ch][2], count[ch][3], count[ch][4]);
            printf("DAILY:ch = %d, temp = %s", ch, temp);
            fputs(temp, fp); // 시설코드, 측정항목, 정상건수, 비정상범위건수, 통신불량건수, 전원단절건수, 점검중건수
         }
      }
      fclose(fp);
   }
}

void make_daily_30mim(time_t	ticks, int idx)
{
   struct tm	*lt;

   uint16_t	dtotal;         		// 일자료건수(TDAH건수 + TOFH건수)
   uint16_t	dtdah;          		// TDAH건수
   uint16_t	dtofh;          		// TOFH건수
   uint16_t	dcount;		     		    // 항목수
   uint16_t	count[MAX_CH][5];		// 항목(채널)별 자료상태통계
   uint16_t total[MAX_CH];
   uint16_t	dptr = 0;
   uint16_t state = 0;
   uint16_t ch, i, j, k;
	
   FILE     *fp = NULL;
   char     filename[64] = {0};
   char     temp[64] = {0};
   char     buff[16] = {0};
   char     *lines;
   char     *token;
	
   dtotal = 0;
   dtdah = 0;
   dtofh = 0;
   for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
   {
      for ( i = 0; i < 5; i++ )
         count[ch][i] = 0;
   }

   dptr = 0;
   lt = localtime(&ticks);
   for(dptr = 0;  dptr < 48;  dptr++)
   {
      sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], lt->tm_mon + 1, lt->tm_mday, dptr);
      fp = fopen(filename, "r");
      if ( fp != NULL )
      {
         lines = fgets(temp, 64, fp);  // 생성코드
         if (lines != NULL)
         {
            if ( temp[0] >= '0' && temp[0] <= '5' )      { dtdah++; dtotal++; }
            else if ( temp[0] >= 'A' && temp[0] <= 'F' ) { dtofh++; dtotal++; }
            //else                                         { dtotal++; }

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
                     strncpy(daily30min[ch].Fcode, temp1, 5);   // 시설코드
                     daily30min[ch].Icode = temp4[0];           // 측정항목
   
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

   if(dtotal != 0 || dtdah != 0 || dtofh == 0)
   {
      //for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      //{
      //   printf("DAILY:daily30min[%d].Fcode = %s, .Icode = %c\n", ch, daily30min[ch].Fcode, daily30min[ch].Icode);
      //}
      //printf("DAILY:dtotal = %d, dtdah = %d, dtofh = %d\n", dtotal, dtdah, dtofh);

      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         total[ch] = 0;
         for ( i = 0; i < 5; i++ )
            total[ch] += count[ch][i];
      }

      //for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      //{
      //   printf("DAILY:count[%d][0] = %d, count[%d][1] = %d, count[%d][2] = %d, count[%d][3] = %d, count[%d][4] = %d, total[%d] = %d\n",
      //          ch, count[ch][0], ch, count[ch][1], ch, count[ch][2], ch, count[ch][3], ch, count[ch][4], ch, total[ch]);
      //}

      dcount = 0;
      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         if ( daily30min[ch].Fcode[0] == 'E' || daily30min[ch].Fcode[0] == 'F' || daily30min[ch].Fcode[0] == 'P' )
            dcount++;
      }
      printf("DAILY:dcount = %d\n", dcount);
   }              

   sprintf(filename, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[idx], lt->tm_mon + 1, lt->tm_mday);
   fp = fopen(filename, "w");
   if ( fp != NULL )
   {
      fputs("0\n", fp);	// 생성코드
      sprintf(temp, "%04d%02d%02d\n%3d\n%3d\n%3d\n%2d\n", lt->tm_year + 1900, lt->tm_mon + 1, lt->tm_mday, dtotal, dtdah, dtofh, dcount);
      fputs(temp, fp);  // YYYYMMDD(마감기준일), 일자료건수, TDAH건수, TOFH건수, 항목수
      for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
      {
         if ( daily30min[ch].Fcode[0] == 'E' || daily30min[ch].Fcode[0] == 'F' || daily30min[ch].Fcode[0] == 'P' )
         {
            memset(temp, 0, sizeof(temp));
            sprintf(temp, "%5s,%c,%3d,%3d,%3d,%3d,%3d", daily30min[ch].Fcode, daily30min[ch].Icode, count[ch][0], count[ch][1], count[ch][2], count[ch][3], count[ch][4]);
            printf("DAILY:ch = %d, temp = %s", ch, temp);
            fputs(temp, fp); // 시설코드, 측정항목, 정상건수, 비정상범위건수, 통신불량건수, 전원단절건수, 점검중건수
         }
      }
      fclose(fp);
   }
}

void basic_timer( void )
{
   char  cmd = 0x77;
   char  buffer[16];

   //system("cat /sys/class/gpio/gpio36/value > /root/lcdbtn.txt");
   //BTNfp = fopen("/root/lcdbtn.txt", "r");
   BTNfp = fopen("/sys/class/gpio/gpio36/value", "r");
   if(BTNfp != NULL)
   {
      memset(buffer, 0, 16);
      fgets(buffer, 16, BTNfp);
      fclose(BTNfp);
      if(atoi(buffer) == 0)
      {
         if(LCDOnFlag == 0 && LCDOnCntr == 0)
         {
            LCDOnFlag = 1;
            LCDOnTimer = 30;
         }
         else
         {
            if(++LCDOnCntr >= 3)
            {
               LCDOnCntr = 1;
               LCDOnFlag = 0;
               LCDOnTimer = 0;
            }
         }
      }
      else
         LCDOnCntr = 0;
   }

   if (write(display_fifo_wfd, (char *)&cmd, 1) < 0) // to wait time event
      printf("Writing data to display_fifo is failed!:%d\n", errno);

   //if((TimeTick%2) == 0)
   {
      if (write(rs485_fifo_wfd, (char *)&cmd, 1) < 0) // to wait time event
         printf("Writing data to rs485_fifo is failed!:%d\n", errno);

      #ifdef RS485_2ND
      if (write(rs485_2_fifo_wfd, (char *)&cmd, 1) < 0) // to wait time event
         printf("Writing data to rs485_fifo is failed!:%d\n", errno);
      #endif
   }

   if((TimeTick%2) == 0)
   {
      if(LED_Flag == 1)
      {
         LED_Flag = 0;
         system("echo 0 > /sys/class/gpio/gpio37/value");
      }
      else
      {
         LED_Flag = 1;
         system("echo 1 > /sys/class/gpio/gpio37/value");
      }

      if (write(main_fifo_wfd, (char *)&cmd, 1) < 0) // to wait time event
         printf("Writing data to main_fifo is failed!:%d\n", errno);
   }

   if(++TimeTick >= 20)    // every 5sec
   {
      TimeTick = 0;
      //if(TimeTickB == 0)
      //{
      //   TimeTickB = 10;   // 50sec waiting time
      //   if (write(clientb_fifo_wfd, (char *)&cmd, 1) < 0) // to wait time event
      //      printf("Writing data to main_fifo is failed!:%d\n", errno);
      //}
      //else
      //   TimeTickB--;
   }

}

int createTimer( timer_t *timerID, int sec, int msec, void *func )	
{  
   struct sigevent      te;  
   struct itimerspec    its;  
   struct sigaction     sa;  

   int   sigNo = SIGRTMIN;  
   #if 0   
   /* Set up signal handler. */  
   sa.sa_flags = SA_SIGINFO;  
   sa.sa_sigaction = func;	 // 타이머 호출시 호출할 함수 
   sigemptyset(&sa.sa_mask);  
  
   if (sigaction(sigNo, &sa, NULL) == -1)	
   {  
      printf("sigaction error\n");
      return -1;	
   }  
   #endif
   /* Set and enable alarm */	
   te.sigev_notify = SIGEV_THREAD;  
   te.sigev_signo = sigNo;  
   te.sigev_value.sival_ptr = timerID;  

   te.sigev_notify_function = func;
   te.sigev_notify_attributes = NULL;
   
   timer_create(CLOCK_REALTIME, &te, timerID);  

   its.it_interval.tv_sec = sec;
   its.it_interval.tv_nsec = msec * 1000000;  
   its.it_value.tv_sec = sec;

   its.it_value.tv_nsec = msec * 1000000;
   timer_settime(*timerID, 0, &its, NULL);  

   return 0;  
}

void Check_Server(void)
{
   struct sockaddr_in  remote_addr;
   int                 sockfd;
   
   int   opt = 1, i;
   char  ip[32] = {0};
   char  port[6] = {0};
   char  eot[2] = {0x04, 0x00};
   char  temp[32] = {0};
   FILE  *fp = NULL;
   char  *lines;

   if(ConnectionStatus == 1)
   {
      RemoveQutation(ServerIP, ip, strlen(ServerIP));
      sprintf(port, "%d", ServerPort);
      
      sockfd = socket(AF_INET, SOCK_STREAM, 0);
      if ( sockfd != -1 )
      {
         struct timeval timeout;

         timeout.tv_sec = 30;  // 30sec
         timeout.tv_usec = 0;
         setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));

         setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
         memset(&remote_addr, 0, sizeof(remote_addr));
         remote_addr.sin_family = AF_INET;
         remote_addr.sin_addr.s_addr = inet_addr(ip);
         remote_addr.sin_port = htons(atoi(port));

         if ( connect(sockfd, (struct sockaddr*)&remote_addr, sizeof(remote_addr)) == 0 )
         {
            write(sockfd, eot, 1);
            LinkStatus = 1;
         }
         close(sockfd);
      }
   }
   else
   {
      sprintf(temp, "ping -c5 %d.%d.%d.%d > /root/ping.txt", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
      //sprintf(temp, "ping -c5 %s > /root/ping.txt", ServerIP);
      system(temp);
   
      fp = fopen("/root/ping.txt", "r");
      i = 0;
      while (!feof(fp))
      {
         lines = fgets(temp, 64, fp);
         if (lines != NULL)
         {
            i++;
         }
      }
      fclose(fp);
      
      if(i <= 4)  ConnectionStatus = 0;
      else        ConnectionStatus = 1;
   }
}

// 파일 기본 : fopen, fclose, fseek
// fopen의 mode : r,w,a,r+,w+,a+,b
// 서식화된 입출력 : fscanf, fprintf,
// 문자단위 : fgetc, fputc
// 문자열단위 : fgets, fputs
// 이진데이터 : fread, fwrite


void Make_Real_DataN(time_t tick1)
{
   struct tm   *lt_data;
   struct tm   cur_time;

   int         i, j, ch, idx, ret;
   int         ptr_5sec;   // 0 ~ 59
   int         ptr_5min;   // 0 ~ 5
   int         data5ptr;   // 0 ~ 287
   int         data30ptr;  // 0 ~ 47

   REPORTDATA  *M5Data;
   REPORTDATA  *M30Data;
   STATUSData  *M5Status;
   STATUSData  *M30Status;
   ChimneyData *CData;

   int         ptr_mon, ptr_day;
   char        datetime[9] = {0};
   char        filename[64] = {0};
   FILE        *fp = NULL;
   char        temp[128] = {0};

   int         flag_tnoh_needed;

   lt_data = localtime(&tick1);
   cur_time.tm_year = lt_data->tm_year;
   cur_time.tm_mon  = lt_data->tm_mon;
   cur_time.tm_mday = lt_data->tm_mday;
   cur_time.tm_hour = lt_data->tm_hour;
   cur_time.tm_min  = lt_data->tm_min;
   cur_time.tm_sec  = lt_data->tm_sec;

   ptr_5min = ((cur_time.tm_min%30) / 5);   // 5분 자료 생성 pointer --> 00분, 05분, 10분, 15분, 20분, 25분
   ptr_mon = cur_time.tm_mon + 1 - 1;
   ptr_day = cur_time.tm_mday - 1;
   
   sprintf(datetime, "%02d%02d%02d%02d", cur_time.tm_year + 1900 - 2000, ptr_mon + 1, ptr_day + 1, cur_time.tm_hour);
   printf("DATA:per 5min(%s%02d%02d)(%d)\n", datetime, cur_time.tm_min, cur_time.tm_sec, ptr_5min);
   data5ptr = Calc_0_287(cur_time.tm_hour, cur_time.tm_min - 4);
   
   // 5분자료 표시
   make_5min_data(ptr_5min, data5ptr);

   fp = fopen("/alive/datetime.txt", "w");
   if ( fp != NULL )
   {
      struct timeval times;
   
      if ( cur_time.tm_min == 59 )  // (cur_time.tm_sec == 56)
      {
         lt_data = localtime(&tick1 + 4);
         sprintf(temp, "%04d-%02d-%02d %02d:%02d:%02d", lt_data->tm_year + 1900, lt_data->tm_mon + 1, lt_data->tm_mday, lt_data->tm_hour, lt_data->tm_min, lt_data->tm_sec);
      }
      else
      {
         sprintf(temp, "%04d-%02d-%02d %02d:%02d:00", cur_time.tm_year + 1900, cur_time.tm_mon + 1, cur_time.tm_mday, cur_time.tm_hour, cur_time.tm_min + 1);
      }
      fprintf(fp, "%s\n", temp);
      fclose(fp);
   
      times.tv_sec = tick1 - TIMEGAP;
      times.tv_usec = 0;
      //settimeofday(&times, NULL);
      system("hwclock -w --utc");
   }

   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         continue;

      CData = &ChimData[i];
      for ( ch = 0; ch < MAX_CH; ch++ )
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         M5Status = &CData->Rep5Min[ptr_5min].Status[ch];
         if ( M5Status->State == 0xFF ) continue;
      
         //printf("Rep5Min Data[%d] : CH[%d] -> State = %d, Operation = %d, PStatus = %d, FacCode = %s, PFacCode = %s, Value = %d\n",
         //       ptr_5min, ch, M5Status->State, M5Status->Operation, M5Status->PStatus, M5Status->FacCode, M5Status->PFacCode, M5Status->Value);
      }

      M5Data = &data5min;
      M5Data->Process = '0';  // 생성
      if(transmode[0] == 0 && TransTime[0] == 9999)   M5Data->Process = '1';  // 생성
      
      sprintf(M5Data->Datetime, "%s%02d", datetime, cur_time.tm_min - 4);
      for ( ch = 0; ch < MAX_CH; ch++ )
      {
         if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
            continue;

         M5Status = &CData->Rep5Min[ptr_5min].Status[ch];
         if (CData->CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
         {
            if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
      
            strcpy(M5Data->Item[ch].Fcode, M5Status->FacCode);
            strcpy(M5Data->Item[ch].Pcode, M5Status->PFacCode);
            sprintf(M5Data->Item[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
            M5Data->Item[ch].Icode = AdcInfoInt[ch].Type[1];               // 측정항목
            M5Data->Item[ch].Dstate = (char)(M5Status->State + '0');       // 자료상태
            M5Data->Item[ch].Rstate = (char)(M5Status->Operation + '0');   // 가동상태
            M5Data->Item[ch].Pstate = (char)(M5Status->PStatus + '0');     // 방지시설정상여부
         }
      }
   
      ret = 0;
      for(idx = 0;  idx < 4;  idx++)
      {
         if(E5Min[i][(cur_time.tm_min%30) / 5].Trans[idx] & 0x80)
         {
            ret = 1;
            break;
         }
      }
      if(ret == 1)
      {
         M5Status = &E5Min[i][(cur_time.tm_min%30) / 5].Status;
         if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
   
         if(M5Status->FacCode[0]  == 'E') strncpy(M5Data->EItem[i].Fcode, M5Status->FacCode, 5);
         else                             strncpy(M5Data->EItem[i].Fcode, "     ", 5);
         if(M5Status->PFacCode[0] == 'E' || M5Status->PFacCode[0] == 'P' || M5Status->PFacCode[0] == 'F')
            strncpy(M5Data->EItem[i].Pcode, M5Status->PFacCode, 5);
         else
            strncpy(M5Data->EItem[i].Pcode, "     ", 5);
         sprintf(M5Data->EItem[i].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
         M5Data->EItem[i].Icode = E5Min[i][(cur_time.tm_min%30) / 5].Info.Type[1];  // 측정항목
         M5Data->EItem[i].Dstate = (char)(M5Status->State + '0');                   // 자료상태
         M5Data->EItem[i].Rstate = (char)(M5Status->Operation + '0');               // 가동상태
         M5Data->EItem[i].Pstate = (char)(M5Status->PStatus + '0');                 // 방지시설정상여부
      }
   
      ret = 0;
      for(idx = 0;  idx < 4;  idx++)
      {
         if(F5Min[i][(cur_time.tm_min%30) / 5].Trans[idx] & 0x80)
         {
            ret = 1;
            break;
         }
      }
      if(ret == 1)
      {
         M5Status = &F5Min[i][(cur_time.tm_min%30) / 5].Status;
         if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
      
         if(M5Status->FacCode[0]  == 'F') strncpy(M5Data->FItem[i].Fcode, M5Status->FacCode, 5);
         else                             strncpy(M5Data->FItem[i].Fcode, "     ", 5);
         strncpy(M5Data->FItem[i].Pcode, "     ", 5);
         sprintf(M5Data->FItem[i].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
         M5Data->FItem[i].Icode = F5Min[i][(cur_time.tm_min%30) / 5].Info.Type[1];  // 측정항목
         M5Data->FItem[i].Dstate = (char)(M5Status->State + '0');                   // 자료상태
         M5Data->FItem[i].Rstate = (char)(M5Status->Operation + '0');               // 가동상태
         M5Data->FItem[i].Pstate = (char)(M5Status->PStatus + '0');                 // 방지시설정상여부
      }
   
      ret = 0;
      for(idx = 0;  idx < 4;  idx++)
      {
         if(P5Min[i][(cur_time.tm_min%30) / 5].Trans[idx] & 0x80)
         {
            ret = 1;
            break;
         }
      }
      if(ret == 1)
      {
         M5Status = &P5Min[i][(cur_time.tm_min%30) / 5].Status;
         if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
      
         if(M5Status->FacCode[0]  == 'P') strncpy(M5Data->PItem[i].Fcode, M5Status->FacCode, 5);
         else                             strncpy(M5Data->PItem[i].Fcode, "     ", 5);
         strncpy(M5Data->PItem[i].Pcode, "     ", 5);
         sprintf(M5Data->PItem[i].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
         M5Data->PItem[i].Icode = P5Min[i][(cur_time.tm_min%30) / 5].Info.Type[1];  // 측정항목
         M5Data->PItem[i].Dstate = (char)(M5Status->State + '0');                   // 자료상태
         M5Data->PItem[i].Rstate = (char)(M5Status->Operation + '0');               // 가동상태
         M5Data->PItem[i].Pstate = (char)(M5Status->PStatus + '0');                 // 방지시설정상여부
      }

      sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[i], cur_time.tm_mon + 1, cur_time.tm_mday, data5ptr);
      printf("DATA:filename = %s\n", filename);
      fp = fopen(filename, "w");
      if ( fp != NULL )
      {
         if(transmode[i] == 0 && TransTime[i] == 9999)         fputs("1\n", fp);
         //else if(ConnectionStatus == 1 && LinkStatus == 0)     fputs("1\n", fp);
         else                                                  fputs("0\n", fp);
   
         fputs(M5Data->Datetime, fp);
         fputs("\n", fp);
         printf("DATA:temp = %s\n", M5Data->Datetime);
   
         for ( ch = 0; ch < MAX_CH; ch++ )
         {
            if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
               continue;

            if (CData->CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M5Data->Item[ch].Fcode, M5Data->Item[ch].Pcode, M5Data->Item[ch].Mvalue,
                       M5Data->Item[ch].Icode, M5Data->Item[ch].Dstate, M5Data->Item[ch].Rstate, M5Data->Item[ch].Pstate);
               printf("DATA:ch = %3d, %s", ch, temp);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(E5Min[i][(cur_time.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            memset(temp, 0, sizeof(temp));
            sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M5Data->EItem[i].Fcode, M5Data->EItem[i].Pcode, M5Data->EItem[i].Mvalue,
                    M5Data->EItem[i].Icode, M5Data->EItem[i].Dstate, M5Data->EItem[i].Rstate, M5Data->EItem[i].Pstate);
            printf("DATA:TR-E -> %s", temp);
            fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
         }
         
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(F5Min[i][(cur_time.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            memset(temp, 0, sizeof(temp));
            sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M5Data->FItem[i].Fcode, M5Data->FItem[i].Pcode, M5Data->FItem[i].Mvalue,
                    M5Data->FItem[i].Icode, M5Data->FItem[i].Dstate, M5Data->FItem[i].Rstate, M5Data->FItem[i].Pstate);
            printf("DATA:TR-F -> %s", temp);
            fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
         }
         
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(P5Min[i][(cur_time.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            memset(temp, 0, sizeof(temp));
            sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M5Data->PItem[i].Fcode, M5Data->PItem[i].Pcode, M5Data->PItem[i].Mvalue,
                    M5Data->PItem[i].Icode, M5Data->PItem[i].Dstate, M5Data->PItem[i].Rstate, M5Data->PItem[i].Pstate);
            printf("DATA:TR-P -> %s", temp);
            fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
         }
         fclose(fp);
   
         strcpy(tofhFIV[i][cur_time.tm_mon][cur_time.tm_mday-1].Data[data5ptr].Time, "HHMM");
         Check_SaveFIV(cur_time.tm_mon + 1, cur_time.tm_mday, data5ptr, i);
         Check_TofhFIV(cur_time.tm_mon + 1, cur_time.tm_mday, i);
      }
   
      if(ptr_5min == 5)    // 30분 자료 생성
      {
         printf("DATA:per 30min(%s%02d%02d)\n", datetime, cur_time.tm_min, cur_time.tm_sec);
         data30ptr = Calc_0_47(cur_time.tm_hour, cur_time.tm_min - 29);
      
         // 30분자료 표시
         make_30min_data();

         for ( ch = 0; ch < MAX_CH; ch++ )
         {
            if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
               continue;

            //M30Status = &ChimData[i].Rep30Min.Status[ch];
            M30Status = &CData->Rep30Min.Status[ch];
            if (M30Status->State == 0xFF ) continue;

            //printf("Rep30Min Data [%d] : State = %d, Operation = %d, PStatus = %d, FacCode = %s, PFacCode = %s, Value = %d\n", ch,
            //       M30Status->State, M30Status->Operation, M30Status->PStatus, M30Status->FacCode, M30Status->PFacCode, M30Status->Value);
         }
   
         M30Data = &data30min;
         M30Data->Process = '0'; // 생성
         if(transmode[i] == 2 && TransTime[i] == 9999)   M30Data->Process = '1';  // 완결
   
         sprintf(M30Data->Datetime, "%s%02d", datetime, cur_time.tm_min - 29);

         flag_tnoh_needed = 0;
         for ( ch = 0; ch < MAX_CH; ch++ )
         {
            if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
               continue;

            M30Status = &CData->Rep30Min.Status[ch];
            if(M30Status->State == 4 || M30Status->State == 2)   M30Status->Value = 0;
            
            if (CData->CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
            {
               strcpy(M30Data->Item[ch].Fcode, M30Status->FacCode);
               strcpy(M30Data->Item[ch].Pcode, M30Status->PFacCode);
               sprintf(M30Data->Item[ch].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
               M30Data->Item[ch].Icode = AdcInfoInt[ch].Type[1];                // 측정항목
               M30Data->Item[ch].Dstate = (char)(M30Status->State + '0');       // 자료상태
               M30Data->Item[ch].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
               M30Data->Item[ch].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
   
               if(CData->CHInfo[ch].CType == 4 && M30Data->Item[ch].Fcode[0] == 'E' && M30Status->PFacCode[0] != ' ')
               {  // 가동상태 (0:미가동, 1~6:가동)
                  if( M30Data->Item[ch].Rstate >= '1' && M30Data->Item[ch].Rstate <= '5') flag_tnoh_needed = 1;   // 부분가동
                  j = M30Data->Item[ch].Pstate;    // 방지시설정상여부 (0:비정상, 1:정상, 3:해당없음, 8:비정상유예, 9:비정상유예)
                  if(j == '0' || j == '8' || j == '9' )                                   flag_tnoh_needed = 1;   // 비정상 또는 비정상유예
   
                  if(flag_tnoh_needed == 1)
                  {
                     TNOHS *tnohs = &tnoh30min.Item[ch];
   
                     strncpy(tnohs->Fcode, M30Data->Item[ch].Fcode, 5);
                     tnohs->Icode = M30Data->Item[ch].Icode;
                     tnohs->Rstate = M30Data->Item[ch].Rstate;
                     tnohs->Pstate = M30Data->Item[ch].Pstate;
                     sprintf(temp, "%s,%c,%c,%c\n", tnohs->Fcode, tnohs->Icode, tnohs->Rstate, tnohs->Pstate);
                     //printf("JONATHAN:ch = %2d, temp = %s", ch, temp);
                  }
               }
            }
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(E30Min[i].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M30Status = &E30Min[i].Status;
            if(M30Status->State == 4 || M30Status->State == 2)   M30Status->Value = 0;
            strcpy(M30Data->EItem[i].Fcode, M30Status->FacCode);
            strcpy(M30Data->EItem[i].Pcode, M30Status->PFacCode);
            sprintf(M30Data->EItem[i].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
            M30Data->EItem[i].Icode = E30Min[i].Info.Type[1];                // 측정항목
            M30Data->EItem[i].Dstate = (char)(M30Status->State + '0');       // 자료상태
            M30Data->EItem[i].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
            M30Data->EItem[i].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
            if(M30Data->EItem[i].Fcode[0] == 'E' && M30Status->PFacCode[0] != ' ')
            {  // 가동상태 (0:미가동, 1~6:가동)
               if( M30Data->EItem[i].Rstate >= '1' && M30Data->EItem[i].Rstate <= '5') flag_tnoh_needed = 1;   // 부분가동
               j = M30Data->EItem[i].Pstate;    // 방지시설정상여부 (0:비정상, 1:정상, 3:해당없음, 8:비정상유예, 9:비정상유예)
               if(j == '0' || j == '8' || j == '9' )                                   flag_tnoh_needed = 1;   // 비정상 또는 비정상유예
               if(flag_tnoh_needed == 1)
               {
                  TNOHS *tnohs = &tnoh30min.EItem;
   
                  strncpy(tnohs->Fcode, M30Data->EItem[i].Fcode, 5);
                  tnohs->Icode = M30Data->EItem[i].Icode;
                  tnohs->Rstate = M30Data->EItem[i].Rstate;
                  tnohs->Pstate = M30Data->EItem[i].Pstate;
               }
            }
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(F30Min[i].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M30Status = &F30Min[i].Status;
            if(M30Status->State == 4 || M30Status->State == 2)   M30Status->Value = 0;
            strcpy(M30Data->FItem[i].Fcode, M30Status->FacCode);
            strcpy(M30Data->FItem[i].Pcode, M30Status->PFacCode);
            sprintf(M30Data->FItem[i].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
            M30Data->FItem[i].Icode = F30Min[i].Info.Type[1];                // 측정항목
            M30Data->FItem[i].Dstate = (char)(M30Status->State + '0');       // 자료상태
            M30Data->FItem[i].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
            M30Data->FItem[i].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
          }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(P30Min[i].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M30Status = &P30Min[i].Status;
            if(M30Status->State == 4 || M30Status->State == 2)   M30Status->Value = 0;
            strcpy(M30Data->PItem[i].Fcode, M30Status->FacCode);
            strcpy(M30Data->PItem[i].Pcode, M30Status->PFacCode);
            sprintf(M30Data->PItem[i].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
            M30Data->PItem[i].Icode = P30Min[i].Info.Type[1];                // 측정항목
            M30Data->PItem[i].Dstate = (char)(M30Status->State + '0');       // 자료상태
            M30Data->PItem[i].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
            M30Data->PItem[i].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
          }
   
         sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[i], cur_time.tm_mon + 1, cur_time.tm_mday, data30ptr);
         printf("DATA:filename = %s\n", filename);
         fp = fopen(filename, "w");
         if ( fp == NULL )
         {
            printf("DATA:creat %s error\n", filename);
         }
         else
         {
            if(transmode[i] == 2 && TransTime[i] == 9999)   fputs("1\n", fp);
            else                                            fputs("0\n", fp);
   
            fputs(M30Data->Datetime, fp);
            fputs("\n", fp);
            printf("DATA:temp = %s\n", M30Data->Datetime);
            
            for ( ch = 0; ch < MAX_CH; ch++ )
            {
               if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
                  continue;

               if (CData->CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
               {
                  memset(temp, 0, sizeof(temp));
                  sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M30Data->Item[ch].Fcode, M30Data->Item[ch].Pcode, M30Data->Item[ch].Mvalue,
                          M30Data->Item[ch].Icode, M30Data->Item[ch].Dstate, M30Data->Item[ch].Rstate, M30Data->Item[ch].Pstate);
                  printf("DATA:ch = %03d, %s", ch, temp);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(E30Min[i].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M30Data->EItem[i].Fcode, M30Data->EItem[i].Pcode, M30Data->EItem[i].Mvalue,
                       M30Data->EItem[i].Icode, M30Data->EItem[i].Dstate, M30Data->EItem[i].Rstate, M30Data->EItem[i].Pstate);
               printf("DATA:TR-E -> %s", temp);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(F30Min[i].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M30Data->FItem[i].Fcode, M30Data->FItem[i].Pcode, M30Data->FItem[i].Mvalue,
                       M30Data->FItem[i].Icode, M30Data->FItem[i].Dstate, M30Data->FItem[i].Rstate, M30Data->FItem[i].Pstate);
               printf("DATA:TR-F -> %s", temp);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(P30Min[i].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M30Data->PItem[i].Fcode, M30Data->PItem[i].Pcode, M30Data->PItem[i].Mvalue,
                       M30Data->PItem[i].Icode, M30Data->PItem[i].Dstate, M30Data->PItem[i].Rstate, M30Data->PItem[i].Pstate);
               printf("DATA:TR-P -> %s", temp);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
            fclose(fp);
   
            //---------------------------------------------------------------------------------------------------------------------------------------------------------------
            // TNOH 자료생성
            //---------------------------------------------------------------------------------------------------------------------------------------------------------------
            if ( flag_tnoh_needed == 1 )
            {
               REPORTTNOH *tnohs = &tnoh30min;
   
               tnohs->Process = '0'; // 생성
               sprintf(tnohs->Datetime, "%s%02d", datetime, cur_time.tm_min - 29);
               sprintf(filename, "%s/tnohH/%02d/%02d/%03d.txt", DataPath[i], cur_time.tm_mon + 1, cur_time.tm_mday, data30ptr);
               printf("DATA:filename = %s\n", filename);
               fp = fopen(filename, "w");
               if ( fp != NULL )
               {
                  fputs("0\n", fp);
                  fputs(tnohs->Datetime, fp);
                  fputs("\n", fp);
                  printf("DATA:temp = %s\n", tnohs->Datetime);
                  
                  for ( ch = 0; ch < MAX_CH; ch++ )
                  {
                     if((AdcInfoInt[ch].Chimney & (1 << i)) == 0)
                        continue;

                     if(tnohs->Item[ch].Fcode[0] == 'E' && CData->CHInfo[ch].CType == 4)
                     {
                        memset(temp, 0, sizeof(temp));
                        sprintf(temp, "%s,%c,%c,%c\n", tnohs->Item[ch].Fcode, tnohs->Item[ch].Icode, tnohs->Item[ch].Rstate, tnohs->Item[ch].Pstate);
                        //printf("DATA:ch = %2d, temp = %s", ch, temp);
                        fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                     }
                  }
   
                  ret = 0;
                  for(ch = 0;  ch < 4;  ch++)
                  {
                     if(E30Min[i].Trans[ch] & 0x80)
                     {
                        ret = 1;
                        break;
                     }
                  }
                  if(ret == 1)
                  {
                     memset(temp, 0, sizeof(temp));
                     sprintf(temp, "%s,%c,%c,%c\n", tnohs->EItem.Fcode, tnohs->EItem.Icode, tnohs->EItem.Rstate, tnohs->EItem.Pstate);
                     printf("DATA:TR-E ->  temp = %s", temp);
                     fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                  }
                  fclose(fp);
               }
            }
            strcpy(tofhHAF[i][cur_time.tm_mon][cur_time.tm_mday-1].Data[data30ptr].Time, "HHMM");
            Check_SaveHAF(cur_time.tm_mon + 1, cur_time.tm_mday, data30ptr, i);
            Check_TofhHAF(cur_time.tm_mon + 1, cur_time.tm_mday, i);
         }
      }
   }
}

void Make_Real_Data(time_t tick1)
{
   struct tm   *lt_data;
   struct tm   cur_time;

   int         i, j, ch, idx, ret;
   int         ptr_5sec;   // 0 ~ 59
   int         ptr_5min;   // 0 ~ 5
   int         data5ptr;   // 0 ~ 287
   int         data30ptr;  // 0 ~ 47
   REPORTDATA  *M5Data;
   REPORTDATA  *M30Data;
   STATUSData  *M5Status;
   STATUSData  *M30Status;
   int         ptr_mon, ptr_day;
   char        datetime[9] = {0};
   char        filename[64] = {0};
   FILE        *fp = NULL;
   char        temp[128] = {0};

   int         flag_tnoh_needed;

   lt_data = localtime(&tick1);
   cur_time.tm_year = lt_data->tm_year;
   cur_time.tm_mon  = lt_data->tm_mon;
   cur_time.tm_mday = lt_data->tm_mday;
   cur_time.tm_hour = lt_data->tm_hour;
   cur_time.tm_min  = lt_data->tm_min;
   cur_time.tm_sec  = lt_data->tm_sec;

   ptr_5min = ((cur_time.tm_min%30) / 5);   // 5분 자료 생성 pointer --> 00분, 05분, 10분, 15분, 20분, 25분
   ptr_mon = cur_time.tm_mon + 1 - 1;
   ptr_day = cur_time.tm_mday - 1;
   
   sprintf(datetime, "%02d%02d%02d%02d", cur_time.tm_year + 1900 - 2000, ptr_mon + 1, ptr_day + 1, cur_time.tm_hour);
   printf("DATA:per 5min(%s%02d%02d)(%d)\n", datetime, cur_time.tm_min, cur_time.tm_sec, ptr_5min);
   data5ptr = Calc_0_287(cur_time.tm_hour, cur_time.tm_min - 4);
   
   // 5분자료 표시
   make_5min_data(ptr_5min, data5ptr);
   for ( ch = 0; ch < MAX_CH; ch++ )
   {
      M5Status = &Rep5Min[ptr_5min].Status[ch];
      if ( M5Status->State == 0xFF ) continue;
   
      printf("Rep5Min Data[%d] : CH[%d] -> State = %d, Operation = %d, PStatus = %d, FacCode = %s, PFacCode = %s, Value = %d\n",
             ptr_5min, ch, M5Status->State, M5Status->Operation, M5Status->PStatus, M5Status->FacCode, M5Status->PFacCode, M5Status->Value);
   }

   M5Data = &data5min;
   M5Data->Process = '0';  // 생성
   if(transmode[0] == 0 && TransTime[0] == 9999)   M5Data->Process = '1';  // 생성
   
   sprintf(M5Data->Datetime, "%s%02d", datetime, cur_time.tm_min - 4);
   for ( ch = 0; ch < MAX_CH; ch++ )
   {
      M5Status = &Rep5Min[ptr_5min].Status[ch];
      if (CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
      {
         if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
   
         strcpy(M5Data->Item[ch].Fcode, M5Status->FacCode);
         strcpy(M5Data->Item[ch].Pcode, M5Status->PFacCode);
         sprintf(M5Data->Item[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
         M5Data->Item[ch].Icode = AdcInfo[ch].Type[1];                  // 측정항목
         M5Data->Item[ch].Dstate = (char)(M5Status->State + '0');       // 자료상태
         M5Data->Item[ch].Rstate = (char)(M5Status->Operation + '0');   // 가동상태
         M5Data->Item[ch].Pstate = (char)(M5Status->PStatus + '0');     // 방지시설정상여부
      }
   }
   
   for( ch = 0; ch < MAX_SS; ch++ )
   {
      if(strcmp(tempSmoke[ch], "null") == 0)
         continue;
   
      ret = 0;
      for(idx = 0;  idx < 4;  idx++)
      {
         if(E5Min[ch][(cur_time.tm_min%30) / 5].Trans[idx] & 0x80)
         {
            ret = 1;
            break;
         }
      }
      if(ret == 1)
      {
         M5Status = &E5Min[ch][(cur_time.tm_min%30) / 5].Status;
         if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
   
         if(M5Status->FacCode[0]  == 'E') strncpy(M5Data->EItem[ch].Fcode, M5Status->FacCode, 5);
         else                             strncpy(M5Data->EItem[ch].Fcode, "     ", 5);
         if(M5Status->PFacCode[0] == 'E' || M5Status->PFacCode[0] == 'P' || M5Status->PFacCode[0] == 'F')
            strncpy(M5Data->EItem[ch].Pcode, M5Status->PFacCode, 5);
         else
            strncpy(M5Data->EItem[ch].Pcode, "     ", 5);
         sprintf(M5Data->EItem[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
         M5Data->EItem[ch].Icode = E5Min[ch][(cur_time.tm_min%30) / 5].Info.Type[1];   // 측정항목
         M5Data->EItem[ch].Dstate = (char)(M5Status->State + '0');      // 자료상태
         M5Data->EItem[ch].Rstate = (char)(M5Status->Operation + '0');  // 가동상태
         M5Data->EItem[ch].Pstate = (char)(M5Status->PStatus + '0');    // 방지시설정상여부
      }
   
      ret = 0;
      for(idx = 0;  idx < 4;  idx++)
      {
         if(F5Min[ch][(cur_time.tm_min%30) / 5].Trans[idx] & 0x80)
         {
            ret = 1;
            break;
         }
      }
      if(ret == 1)
      {
         M5Status = &F5Min[ch][(cur_time.tm_min%30) / 5].Status;
         if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
      
         if(M5Status->FacCode[0]  == 'F') strncpy(M5Data->FItem[ch].Fcode, M5Status->FacCode, 5);
         else                             strncpy(M5Data->FItem[ch].Fcode, "     ", 5);
         strncpy(M5Data->FItem[ch].Pcode, "     ", 5);
         sprintf(M5Data->FItem[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
         M5Data->FItem[ch].Icode = F5Min[ch][(cur_time.tm_min%30) / 5].Info.Type[1];   // 측정항목
         M5Data->FItem[ch].Dstate = (char)(M5Status->State + '0');      // 자료상태
         M5Data->FItem[ch].Rstate = (char)(M5Status->Operation + '0');  // 가동상태
         M5Data->FItem[ch].Pstate = (char)(M5Status->PStatus + '0');    // 방지시설정상여부
      }
   
      ret = 0;
      for(idx = 0;  idx < 4;  idx++)
      {
         if(P5Min[ch][(cur_time.tm_min%30) / 5].Trans[idx] & 0x80)
         {
            ret = 1;
            break;
         }
      }
      if(ret == 1)
      {
         M5Status = &P5Min[ch][(cur_time.tm_min%30) / 5].Status;
         if(M5Status->State == 4 || M5Status->State == 2)   M5Status->Value = 0;
      
         if(M5Status->FacCode[0]  == 'P') strncpy(M5Data->PItem[ch].Fcode, M5Status->FacCode, 5);
         else                             strncpy(M5Data->PItem[ch].Fcode, "     ", 5);
         strncpy(M5Data->PItem[ch].Pcode, "     ", 5);
         sprintf(M5Data->PItem[ch].Mvalue, "%6.2f", ((double)M5Status->Value / 10.0));
         M5Data->PItem[ch].Icode = P5Min[ch][(cur_time.tm_min%30) / 5].Info.Type[1];   // 측정항목
         M5Data->PItem[ch].Dstate = (char)(M5Status->State + '0');      // 자료상태
         M5Data->PItem[ch].Rstate = (char)(M5Status->Operation + '0');  // 가동상태
         M5Data->PItem[ch].Pstate = (char)(M5Status->PStatus + '0');    // 방지시설정상여부
      }
   }

   for(idx = 0;  idx < MAX_SS;  idx++)
   {
      if(strcmp(tempSmoke[idx], "null") == 0)
         continue;
   
      sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday, data5ptr);
      printf("DATA:filename = %s\n", filename);
      fp = fopen(filename, "w");
      if ( fp != NULL )
      {
         if(transmode[idx] == 0 && TransTime[idx] == 9999)  fputs("1\n", fp);
         //else if(ConnectionStatus == 1 && LinkStatus == 0)  fputs("1\n", fp);
         else                                               fputs("0\n", fp);
   
         fputs(M5Data->Datetime, fp);
         fputs("\n", fp);
         printf("DATA:temp = %s\n", M5Data->Datetime);
   
         for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
         {
            if (CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M5Data->Item[ch].Fcode, M5Data->Item[ch].Pcode, M5Data->Item[ch].Mvalue,
                       M5Data->Item[ch].Icode, M5Data->Item[ch].Dstate, M5Data->Item[ch].Rstate, M5Data->Item[ch].Pstate);
               printf("DATA:ch = %2d, temp = %s", ch, temp);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(E5Min[idx][(cur_time.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            memset(temp, 0, sizeof(temp));
            sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M5Data->EItem[idx].Fcode, M5Data->EItem[idx].Pcode, M5Data->EItem[idx].Mvalue,
                    M5Data->EItem[idx].Icode, M5Data->EItem[idx].Dstate, M5Data->EItem[idx].Rstate, M5Data->EItem[idx].Pstate);
            printf("DATA:TR-E ->  temp = %s", temp);
            fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
         }
         
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(F5Min[idx][(cur_time.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            memset(temp, 0, sizeof(temp));
            sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M5Data->FItem[idx].Fcode, M5Data->FItem[idx].Pcode, M5Data->FItem[idx].Mvalue,
                    M5Data->FItem[idx].Icode, M5Data->FItem[idx].Dstate, M5Data->FItem[idx].Rstate, M5Data->FItem[idx].Pstate);
            printf("DATA:TR-F ->  temp = %s", temp);
            fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
         }
         
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(P5Min[idx][(cur_time.tm_min%30) / 5].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            memset(temp, 0, sizeof(temp));
            sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M5Data->PItem[idx].Fcode, M5Data->PItem[idx].Pcode, M5Data->PItem[idx].Mvalue,
                    M5Data->PItem[idx].Icode, M5Data->PItem[idx].Dstate, M5Data->PItem[idx].Rstate, M5Data->PItem[idx].Pstate);
            printf("DATA:TR-P ->  temp = %s", temp);
            fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
         }
         fclose(fp);

         strcpy(tofhFIV[idx][cur_time.tm_mon][cur_time.tm_mday-1].Data[data5ptr].Time, "HHMM");
         Check_SaveFIV(cur_time.tm_mon + 1, cur_time.tm_mday, data5ptr, idx);
         Check_TofhFIV(cur_time.tm_mon + 1, cur_time.tm_mday, idx);
      }
   
      fp = fopen("/alive/datetime.txt", "w");
      if ( fp != NULL )
      {
         struct timeval times;
   
         if ( cur_time.tm_min == 59 )  // (cur_time.tm_sec == 56)
         {
            lt_data = localtime(&tick1 + 4);
            sprintf(temp, "%04d-%02d-%02d %02d:%02d:%02d", lt_data->tm_year + 1900, lt_data->tm_mon + 1, lt_data->tm_mday, lt_data->tm_hour, lt_data->tm_min, lt_data->tm_sec);
         }
         else
         {
            sprintf(temp, "%04d-%02d-%02d %02d:%02d:00", cur_time.tm_year + 1900, cur_time.tm_mon + 1, cur_time.tm_mday, cur_time.tm_hour, cur_time.tm_min + 1);
         }
         fprintf(fp, "%s\n", temp);
         fclose(fp);
   
         times.tv_sec = tick1 - TIMEGAP;
         times.tv_usec = 0;
         //settimeofday(&times, NULL);
         system("hwclock -w --utc");
      }
   }
   
   if(ptr_5min == 5)    // 30분 자료 생성
   {
      printf("DATA:per 30min(%s%02d%02d)\n", datetime, cur_time.tm_min, cur_time.tm_sec);
      data30ptr = Calc_0_47(cur_time.tm_hour, cur_time.tm_min - 29);
   
      // 30분자료 표시
      make_30min_data();
      #if 0
      for ( ch = 0; ch < MAX_CH; ch++ )
      {
         M30Status = &Rep30Min.Status[ch];
         if (M30Status->State == 0xFF ) continue;
         printf("Rep30Min Data [%d] : State = %d, Operation = %d, PStatus = %d, FacCode = %s, PFacCode = %s, Value = %d\n", ch,
                M30Status->State, M30Status->Operation, M30Status->PStatus, M30Status->FacCode, M30Status->PFacCode, M30Status->Value);
      }
      #endif
   
      M30Data = &data30min;
   
      sprintf(M30Data->Datetime, "%s%02d", datetime, cur_time.tm_min - 29);
      for(idx = 0;  idx < MAX_SS;  idx++)
      {
         M30Data->Process = '0'; // 생성
         if(transmode[idx] == 2 && TransTime[idx] == 9999)  M30Data->Process = '1';  // 완료

         if(strcmp(tempSmoke[idx], "null") == 0)
            continue;
   
         flag_tnoh_needed = 0;
         for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
         {
            M30Status = &Rep30Min.Status[ch];
            if(M30Status->State == 4 || M30Status->State == 2)   M30Status->Value = 0;
            
            if (CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
            {
               strcpy(M30Data->Item[ch].Fcode, M30Status->FacCode);
               strcpy(M30Data->Item[ch].Pcode, M30Status->PFacCode);
               sprintf(M30Data->Item[ch].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
               M30Data->Item[ch].Icode = AdcInfo[ch].Type[1];   // 측정항목
               M30Data->Item[ch].Dstate = (char)(M30Status->State + '0');       // 자료상태
               M30Data->Item[ch].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
               M30Data->Item[ch].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
   
               if(CHInfo[ch].CType == 4 && M30Data->Item[ch].Fcode[0] == 'E' && M30Status->PFacCode[0] != ' ')
               {  // 가동상태 (0:미가동, 1~6:가동)
                  if( M30Data->Item[ch].Rstate >= '1' && M30Data->Item[ch].Rstate <= '5') flag_tnoh_needed = 1;   // 부분가동
                  i = M30Data->Item[ch].Pstate;    // 방지시설정상여부 (0:비정상, 1:정상, 3:해당없음, 8:비정상유예, 9:비정상유예)
                  if(i == '0' || i == '8' || i == '9' )                                   flag_tnoh_needed = 1;   // 비정상 또는 비정상유예
   
                  if(flag_tnoh_needed == 1)
                  {
                     TNOHS *tnohs = &tnoh30min.Item[ch];
   
                     strncpy(tnohs->Fcode, M30Data->Item[ch].Fcode, 5);
                     tnohs->Icode = M30Data->Item[ch].Icode;
                     tnohs->Rstate = M30Data->Item[ch].Rstate;
                     tnohs->Pstate = M30Data->Item[ch].Pstate;
                  }
               }
            }
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(E30Min[idx].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M30Status = &E30Min[idx].Status;
            if(M30Status->State == 4 || M30Status->State == 2)   M30Status->Value = 0;
            strcpy(M30Data->EItem[idx].Fcode, M30Status->FacCode);
            strcpy(M30Data->EItem[idx].Pcode, M30Status->PFacCode);
            sprintf(M30Data->EItem[idx].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
            M30Data->EItem[idx].Icode = E30Min[idx].Info.Type[1];              // 측정항목
            M30Data->EItem[idx].Dstate = (char)(M30Status->State + '0');       // 자료상태
            M30Data->EItem[idx].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
            M30Data->EItem[idx].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
            if(M30Data->EItem[idx].Fcode[0] == 'E' && M30Status->PFacCode[0] != ' ')
            {  // 가동상태 (0:미가동, 1~6:가동)
               if( M30Data->EItem[idx].Rstate >= '1' && M30Data->EItem[idx].Rstate <= '5')   flag_tnoh_needed = 1;   // 부분가동
               i = M30Data->EItem[idx].Pstate;    // 방지시설정상여부 (0:비정상, 1:정상, 3:해당없음, 8:비정상유예, 9:비정상유예)
               if(i == '0' || i == '8' || i == '9' )                                         flag_tnoh_needed = 1;   // 비정상 또는 비정상유예
               if(flag_tnoh_needed == 1)
               {
                  TNOHS *tnohs = &tnoh30min.EItem;
   
                  strncpy(tnohs->Fcode, M30Data->EItem[idx].Fcode, 5);
                  tnohs->Icode = M30Data->EItem[idx].Icode;
                  tnohs->Rstate = M30Data->EItem[idx].Rstate;
                  tnohs->Pstate = M30Data->EItem[idx].Pstate;
               }
            }
         }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(F30Min[idx].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M30Status = &F30Min[idx].Status;
            if(M30Status->State == 4 || M30Status->State == 2)   M30Status->Value = 0;
            strcpy(M30Data->FItem[idx].Fcode, M30Status->FacCode);
            strcpy(M30Data->FItem[idx].Pcode, M30Status->PFacCode);
            sprintf(M30Data->FItem[idx].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
            M30Data->FItem[idx].Icode = F30Min[idx].Info.Type[1];              // 측정항목
            M30Data->FItem[idx].Dstate = (char)(M30Status->State + '0');       // 자료상태
            M30Data->FItem[idx].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
            M30Data->FItem[idx].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
          }
   
         ret = 0;
         for(ch = 0;  ch < 4;  ch++)
         {
            if(P30Min[idx].Trans[ch] & 0x80)
            {
               ret = 1;
               break;
            }
         }
         if(ret == 1)
         {
            M30Status = &P30Min[idx].Status;
            if(M30Status->State == 4 || M30Status->State == 2)   M30Status->Value = 0;
            strcpy(M30Data->PItem[idx].Fcode, M30Status->FacCode);
            strcpy(M30Data->PItem[idx].Pcode, M30Status->PFacCode);
            sprintf(M30Data->PItem[idx].Mvalue, "%6.2f", ((double)M30Status->Value / 10.0));
            M30Data->PItem[idx].Icode = P30Min[idx].Info.Type[1];              // 측정항목
            M30Data->PItem[idx].Dstate = (char)(M30Status->State + '0');       // 자료상태
            M30Data->PItem[idx].Rstate = (char)(M30Status->Operation + '0');   // 가동상태
            M30Data->PItem[idx].Pstate = (char)(M30Status->PStatus + '0');     // 방지시설정상여부
          }
   
         sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday, data30ptr);
         printf("DATA:filename = %s\n", filename);
         fp = fopen(filename, "w");
         if ( fp == NULL )
         {
            printf("DATA:creat %s error\n", filename);
         }
         else
         {
            if(transmode[idx] == 2 && TransTime[idx] == 9999)  fputs("1\n", fp);
            else                                               fputs("0\n", fp);
   
            fputs(M30Data->Datetime, fp);
            fputs("\n", fp);
            printf("DATA:temp = %s\n", M30Data->Datetime);
            
            for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
            {
               if (CHInfo[ch].CType > 0 /*&& ChkCType6(ch)*/)
               {
                  memset(temp, 0, sizeof(temp));
                  sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M30Data->Item[ch].Fcode, M30Data->Item[ch].Pcode, M30Data->Item[ch].Mvalue,
                          M30Data->Item[ch].Icode, M30Data->Item[ch].Dstate, M30Data->Item[ch].Rstate, M30Data->Item[ch].Pstate);
                  printf("DATA:ch = %2d, temp = %s", ch, temp);
                  fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
               }
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(E30Min[idx].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M30Data->EItem[idx].Fcode, M30Data->EItem[idx].Pcode, M30Data->EItem[idx].Mvalue,
                       M30Data->EItem[idx].Icode, M30Data->EItem[idx].Dstate, M30Data->EItem[idx].Rstate, M30Data->EItem[idx].Pstate);
               printf("DATA:TR-E ->  temp = %s", temp);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(F30Min[idx].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M30Data->FItem[idx].Fcode, M30Data->FItem[idx].Pcode, M30Data->FItem[idx].Mvalue,
                       M30Data->FItem[idx].Icode, M30Data->FItem[idx].Dstate, M30Data->FItem[idx].Rstate, M30Data->FItem[idx].Pstate);
               printf("DATA:TR-F ->  temp = %s", temp);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
   
            ret = 0;
            for(ch = 0;  ch < 4;  ch++)
            {
               if(P30Min[idx].Trans[ch] & 0x80)
               {
                  ret = 1;
                  break;
               }
            }
            if(ret == 1)
            {
               memset(temp, 0, sizeof(temp));
               sprintf(temp, "%s,%s,%s,%c,%c,%c,%c\n", M30Data->PItem[idx].Fcode, M30Data->PItem[idx].Pcode, M30Data->PItem[idx].Mvalue,
                       M30Data->PItem[idx].Icode, M30Data->PItem[idx].Dstate, M30Data->PItem[idx].Rstate, M30Data->PItem[idx].Pstate);
               printf("DATA:TR-P ->  temp = %s", temp);
               fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
            }
            fclose(fp);
   
            //---------------------------------------------------------------------------------------------------------------------------------------------------------------
            // TNOH 자료생성
            //---------------------------------------------------------------------------------------------------------------------------------------------------------------
            if ( flag_tnoh_needed == 1 )
            {
               REPORTTNOH *tnohs = &tnoh30min;
   
               tnohs->Process = '0'; // 생성
               sprintf(tnohs->Datetime, "%s%02d", datetime, cur_time.tm_min - 29);
               sprintf(filename, "%s/tnohH/%02d/%02d/%03d.txt", DataPath[idx], cur_time.tm_mon + 1, cur_time.tm_mday, data30ptr);
               printf("DATA:filename = %s\n", filename);
               fp = fopen(filename, "w");
               if ( fp != NULL )
               {
                  fputs("0\n", fp);
                  fputs(tnohs->Datetime, fp);
                  fputs("\n", fp);
                  printf("DATA:temp = %s\n", tnohs->Datetime);
                  
                  for ( ch = FirstCH[idx]; ch < LastCH[idx]; ch++ )
                  {
                     if(tnohs->Item[ch].Fcode[0] == 'E' && CHInfo[ch].CType == 4)
                     {
                        memset(temp, 0, sizeof(temp));
                        sprintf(temp, "%s,%c,%c,%c\n", tnohs->Item[ch].Fcode, tnohs->Item[ch].Icode, tnohs->Item[ch].Rstate, tnohs->Item[ch].Pstate);
                        printf("DATA:ch = %2d, temp = %s", ch, temp);
                        fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                     }
                  }
   
                  ret = 0;
                  for(ch = 0;  ch < 4;  ch++)
                  {
                     if(E30Min[idx].Trans[ch] & 0x80)
                     {
                        ret = 1;
                        break;
                     }
                  }
                  if(ret == 1)
                  {
                     memset(temp, 0, sizeof(temp));
                     sprintf(temp, "%s,%c,%c,%c\n", tnohs->EItem.Fcode, tnohs->EItem.Icode, tnohs->EItem.Rstate, tnohs->EItem.Pstate);
                     printf("DATA:TR-E ->  temp = %s", temp);
                     fputs(temp, fp); // 시설코드, 방지코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                  }
                  fclose(fp);
               }
            }
            strcpy(tofhHAF[idx][cur_time.tm_mon][cur_time.tm_mday-1].Data[data30ptr].Time, "HHMM");
            Check_SaveHAF(cur_time.tm_mon + 1, cur_time.tm_mday, data30ptr, idx);
            Check_TofhHAF(cur_time.tm_mon + 1, cur_time.tm_mday, idx);
         }
      }
   }
}

int main(int argc, char **argv)
{
   struct tm   *lt_start, *lt_end, *lt_data;
   struct tm	cur_time;

   time_t      ticks1, ticks2, ticks3;

   pthread_t   m_thread_id[10];
   pthread_attr_t attr;

   int         sts, ret;
   FILE        *fp = NULL;

   char        filename[64] = {0};
   char        temp[128] = {0};
   int         i, j, ch, idx;
   char        *lines;

   REPORTDATA  *M5Data;
   REPORTDATA  *M30Data;

   STATUSData  *M5Status;
   STATUSData  *M30Status;

   client_cmd_t   cmd_a, pre_cmd_a[MAX_SS];
   clientB_cmd_t  cmd_b;

   int         main_rfd;
   int         TxTTIM = 0;
   #if 0
   fd_set      readfds, temps;
   #endif

   //--------------------------------------------------------------------------------------------------------
   setvbuf(stdout, NULL, _IOLBF, 0);  // 줄 단위 버퍼링
   pid = getpid();
   printf( "저의 프로세스 ID는 %d 입니다.\n", pid);
   //--------------------------------------------------------------------------------------------------------
   for(i = 0;  i < MAX_SS;  i++)
   {
      transmode[i] = 0;
      TransTime[i] = 9999;
      TransFlag[i] = 1;
      TransOKFlag[i] = 0;

      startcnt[i] = 6;
      stopcnt[i] = 6;
      StartDely[i] = 30;
      StopDely[i] = 30;

      flag_data_to_clientB[i] = 0;
      strcpy(tempSmoke[i], "null");
      strcpy(SmokeStack[i], "\"null\"");

      if(i == 0)  memset(DataPath[0], 0x00, 10);
      else        sprintf(DataPath[i], "/gateway%d", i);

      FirstCH[i] = 0;
      LastCH[i] = 0;
   }
   LastCH[0] = MAX_CH;
   //--------------------------------------------------------------------------------------------------------
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(i == 0)        sprintf(filename, "/setup/transmode.txt");
      else              sprintf(filename, "/setup/transmode%d.txt", i);

      fp = fopen(filename, "r");
   
      if ( fp == NULL )
      {  // 파일이 없음 ==> 파일을 생성함
         printf("/setup/transmode.txt 파일이 없어 생성함\n");
         sprintf(temp, "echo 0 > %s", filename);
         system(temp);
         transmode[i] = 0;
      }
      else
      {  // 파일이 있음
         fscanf(fp, "%s", temp);
         transmode[i] = atoi(temp);
         fclose(fp);
      }
      printf("Transmode[%d] = %d\n", i, transmode[i]);
   }
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/gwcode.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/gwcode.txt 파일이 없어 생성함\n");
      system("echo CCIOT-D > /setup/gwcode.txt");
      strcpy(GWModel, "CCIOT-D");
   }
   else
   {  // 파일이 있음
      //fscanf(fp, "%s", GWModel);
      fclose(fp);
   }
   printf("GWCode = %s, %s, %s\n", GWModel, GWModelM, GWModelT);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/gwver.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/gwver.txt 파일이 없어 생성함\n");
      system("echo CCRI-D-01-LUX-D5.01 > /setup/gwver.txt");
      strcpy(FWVersion, "CCRI-D-01-LUX-D5.01");
   }
   else
   {  // 파일이 있음
      //fscanf(fp, "%s", FWVersion);
      fclose(fp);
   }
   //strncpy(&FWVersion[17], FWVerSW, 2);
   printf("FWVerSW = %s, %s, %s\n", FWVerSW, FWVerSWM, FWVerSWT);
   printf("GWVer = %s, %s, %s\n", FWVersion, FWVersionM, FWVersionT);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/dhcpflag.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/dhcpflag.txt 파일이 없어 생성함\n");
      system("echo 0 > /setup/dhcpflag.txt");
      DHCPFlag = 0;
   }
   else
   {  // 파일이 있음
      fscanf(fp, "%s", temp);
      DHCPFlag = atoi(temp);
      fclose(fp);
   }
   printf("DHCPFlag = %d\n", DHCPFlag);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/gwaddr.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/gwaddr.txt 파일이 없어 생성함\n");
      system("echo 192.168.1.1 > /setup/gwaddr.txt");
      GWAddr[0] = 192;
      GWAddr[1] = 168;
      GWAddr[2] = 1;
      GWAddr[3] = 1;
   }
   else
   {  // 파일이 있음
      char temp1[5], temp2[5], temp3[5], temp4[5];

      fscanf(fp, "%s", temp);
      fclose(fp);
      sscanf(temp, "%[^.].%[^.].%[^.].%[^.]", temp1, temp2, temp3, temp4);
      GWAddr[0] = atoi(temp1);
      GWAddr[1] = atoi(temp2);
      GWAddr[2] = atoi(temp3);
      GWAddr[3] = atoi(temp4);
   }
   printf("GWAddr[0..3] = %d.%d.%d.%d\n", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/ipaddr.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/ipaddr.txt 파일이 없어 생성함\n");
      system("echo 192.168.1.2 > /setup/ipaddr.txt");
      IPAddr[0] = 192;
      IPAddr[1] = 168;
      IPAddr[2] = 1;
      IPAddr[3] = 2;
   }
   else
   {  // 파일이 있음
      char temp1[5], temp2[5], temp3[5], temp4[5];

      fscanf(fp, "%s", temp);
      fclose(fp);
      sscanf(temp, "%[^.].%[^.].%[^.].%[^.]", temp1, temp2, temp3, temp4);
      IPAddr[0] = atoi(temp1);
      IPAddr[1] = atoi(temp2);
      IPAddr[2] = atoi(temp3);
      IPAddr[3] = atoi(temp4);
   }
   printf("IPAddr[0..3] = %d.%d.%d.%d\n", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/netmask.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/netmask.txt 파일이 없어 생성함\n");
      system("echo 255.255.255.0 > /setup/netmask.txt");
      NetMask[0] = 255;
      NetMask[1] = 255;
      NetMask[2] = 255;
      NetMask[3] = 0;
   }
   else
   {  // 파일이 있음
      char temp1[5], temp2[5], temp3[5], temp4[5];

      fscanf(fp, "%s", temp);
      fclose(fp);
      sscanf(temp, "%[^.].%[^.].%[^.].%[^.]", temp1, temp2, temp3, temp4);
      NetMask[0] = atoi(temp1);
      NetMask[1] = atoi(temp2);
      NetMask[2] = atoi(temp3);
      NetMask[3] = atoi(temp4);
   }
   printf("NetMask[0..3] = %d.%d.%d.%d\n", NetMask[0], NetMask[1], NetMask[2], NetMask[3]);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/localport.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/localport.txt 파일이 없어 생성함\n");
      system("echo 5010 > /setup/localport.txt");
      LocalPort = 5010;
   }
   else
   {  // 파일이 있음
      fscanf(fp, "%s", temp);
      LocalPort = atoi(temp);
      fclose(fp);
   }
   printf("LocalPort = %d\n", LocalPort);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/serverip.txt", "r");
   if ( fp == NULL )
   {	// 파일이 없음 ==> 파일을 생성함
      printf("/setup/serverip.txt 파일이 없어 생성함\n");
      system("echo \"192.168.1.150\" > /setup/serverip.txt");
      strcpy(ServerIP, "\"192.168.1.150\"");
   }
   else
   {  // 파일이 있음
      fscanf(fp, "%s", ServerIP);
      fclose(fp);
   }
   printf("ServerIP = %s\n", ServerIP);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/adccal.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/ADCCal.txt 파일이 없어 생성함\n");
      system("echo 0 > /setup/adccal.txt");
      ADCCal = 0;
   }
   else
   {  // 파일이 있음
      fscanf(fp, "%s", temp);
      ADCCal = atoi(temp);
      fclose(fp);
   }
   printf("ADC Calibration = %d\n", ADCCal);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/serverport.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/serverport.txt 파일이 없어 생성함\n");
      system("echo 9090 > /setup/serverport.txt");
      ServerPort = 9090;
   }
   else
   {  // 파일이 있음
      fscanf(fp, "%s", temp);
      ServerPort = atoi(temp);
      fclose(fp);
   }
   printf("ServerPort = %d\n", ServerPort);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/comcode.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/comcode.txt 파일이 없어 생성함\n");
      system("echo \"9900001\" > /setup/comcode.txt");
      strcpy(ComCode, "\"9900001\"");
   }
   else
   {  // 파일이 있음
      fscanf(fp, "%s", ComCode);
      fclose(fp);
   }
   printf("ComCode = %s\n", ComCode);
   //--------------------------------------------------------------------------------------------------------
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(i == 0)        sprintf(filename, "/setup/smokestack.txt");
      else              sprintf(filename, "/setup/smokestack%d.txt", i);

      fp = fopen(filename, "r");
   
      if ( fp == NULL )
      {  // 파일이 없음 ==> 파일을 생성함
         if(i == 0)
         {
            printf("/setup/smokestack.txt 파일이 없어 생성함\n");
            sprintf(temp, "echo \"001\" > %s", filename);
            system(temp);
            strcpy(SmokeStack[0], "\"001\"");
         }
      }
      else
      {  // 파일이 있음
         fscanf(fp, "%s", SmokeStack[i]);
         fclose(fp);
      }
   }

   printf("SmokeStack = ");
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(strncmp(SmokeStack[i], "\"null\"", 6) == 0)
         break;

      printf("%s \n", SmokeStack[i]);
   }
   printf("\n");
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/adcoffset.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/uarttype.txt 파일이 없어 생성함\n");
      system("echo 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 > /setup/adcoffset.txt");
      for(i = 0;  i < MAX_ADC_CH;  i++)  ADCOffset[i] = 0;
   }
   else
   {  // 파일이 있음
      char temp1[MAX_ADC_CH][5];

      fscanf(fp, "%s", temp);
      fclose(fp);
      sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]",
             temp1 [0], temp1 [1], temp1 [2], temp1 [3], temp1 [4], temp1 [5], temp1[6], temp1[7], temp1[8], temp1[9],
             temp1[10], temp1[11], temp1[12], temp1[13], temp1[14], temp1[15]);
      for(i = 0;  i < MAX_ADC_CH;  i++)  ADCOffset[i] = atoi(temp1[i]);
   }
   printf("ADC Offset = %d/%d/%d/%d %d/%d/%d/%d %d/%d/%d/%d %d/%d/%d/%d\n", ADCOffset[0], ADCOffset[1], ADCOffset[2],
          ADCOffset[3], ADCOffset[4], ADCOffset[5], ADCOffset[6], ADCOffset[7], ADCOffset[8], ADCOffset[9],
          ADCOffset[10], ADCOffset[11], ADCOffset[12], ADCOffset[13], ADCOffset[14], ADCOffset[15]);
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/uarttype.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/uarttype.txt 파일이 없어 생성함\n");
      system("echo 0.0.0.0.0.0.0.0.0.0 > /setup/uarttype.txt");
      for(i = 0;  i < 10;  i++)  UartType[i] = 0;
   }
   else
   {  // 파일이 있음
      char temp1[10][5];

      fscanf(fp, "%s", temp);
      fclose(fp);
      sscanf(temp, "%[^.].%[^.].%[^.].%[^.].%[^.].%[^.].%[^.].%[^.].%[^.].%[^.]", temp1[0], temp1[1], 
             temp1[2], temp1[3], temp1[4], temp1[5], temp1[6], temp1[7], temp1[8], temp1[9]);
      for(i = 0;  i < 10;  i++)  UartType[i] = atoi(temp1[i]);
   }
   printf("UartType[0..9] = %d.%d.%d.%d.%d.%d.%d.%d.%d.%d\n", UartType[0], UartType[1], UartType[2], 
          UartType[3], UartType[4], UartType[5], UartType[6], UartType[7], UartType[8], UartType[9]);
   //--------------------------------------------------------------------------------------------------------
   memset((char *) &AdcInfo, 0, sizeof(ADC_Info) * MAX_CH);
   memset((char *) &AdcInfoInt, 0, sizeof(ADC_InfoN) * MAX_CH);
   memset((char *) &CHInfo, 0xFF, sizeof(CHANNELInfo) * MAX_CH);
   for(i = 0;  i < MAX_CH;  i++)
   {
      ValidADC[i] = 0xFF;
      BSStatus[i] = 0;
      SStatus[i]  = 0;
      OPStatus[i] = 0;
      SensorStatus[i] = 0;
   }

   for ( i = 0;  i < MAX_CH;  i++ )
   {
      char  temp1[10], temp2[10], temp3[10], temp4[10];

      sprintf(temp, "/setup/adc%d.txt", i);
      fp = fopen(temp, "r");
      if ( fp == NULL )
      {	// 파일이 없음 ==> 파일을 생성함
         //sprintf(temp, "echo \"null\";\"null\";\"null\";\"null\";\"null\";0;0;0;0 > /setup/adc%d.txt", i);
         //system(temp);
         strcpy(AdcInfo[i].Type, "\"null\"");
         strcpy(AdcInfo[i].Status, "\"null\"");
         strcpy(AdcInfo[i].Facility, "\"null\"");
         strcpy(AdcInfo[i].PFacility, "\"null\"");
         strcpy(AdcInfo[i].Option, "\"null\"");
      }
      else
      {	// 파일이 있음
         memset(temp1, 0x00, sizeof(temp1));
         memset(temp2, 0x00, sizeof(temp2));
         memset(temp3, 0x00, sizeof(temp3));
         memset(temp4, 0x00, sizeof(temp4));

         fscanf(fp, "%s", temp);
         sscanf(temp, "%[^;];%[^;];%[^;];%[^;];%[^;];%[^;];%[^;];%[^;];%[^;]", AdcInfo[i].Type, AdcInfo[i].Status, AdcInfo[i].Facility, 
         AdcInfo[i].PFacility, AdcInfo[i].Option, temp1, temp2, temp3, temp4 );

         AdcInfo[i].Min = atof(temp1)*10;
         AdcInfo[i].Ref = atof(temp2)*10;
         AdcInfo[i].Max = atof(temp3)*10;

         AdcInfo[i].OptValue = atoi(temp4);
         fclose(fp);
      }
      memset(temp1, 0x00, sizeof(temp1));
      memset(temp2, 0x00, sizeof(temp2));
      memset(temp3, 0x00, sizeof(temp3));
      memset(temp4, 0x00, sizeof(temp4));

      RemoveQutation(AdcInfo[i].Status,    temp1, strlen(AdcInfo[i].Status));
      RemoveQutation(AdcInfo[i].Facility,  temp2, strlen(AdcInfo[i].Facility));
      RemoveQutation(AdcInfo[i].PFacility, temp3, strlen(AdcInfo[i].PFacility));
      RemoveQutation(AdcInfo[i].Option,    temp4, strlen(AdcInfo[i].PFacility));

      if(strcmp(AdcInfo[i].Type, "\"null\"") != 0)
         printf("Info[%2d] : %c, %s, %s, %s, %2s, Min=%5.1f, Ref=%5.1f, Max=%5.1f, 비율=%d\n", i,
                (strncmp(AdcInfo[i].Type, "\"null\"", 6) == 0) ? ' ' : AdcInfo[i].Type[1],
                (strcmp(temp1, "null") == 0) ?   "   " : temp1, (strcmp(temp2, "null") == 0) ? "     " : temp2,
                (strcmp(temp3, "null") == 0) ? "     " : temp3, (strcmp(temp4, "null") == 0) ? "  " : temp4,
                (double)AdcInfo[i].Min/10, (double)AdcInfo[i].Ref/10, (double)AdcInfo[i].Max/10, AdcInfo[i].OptValue);

      strcpy(AdcInfoInt[i].Type,       AdcInfo[i].Type);
      strcpy(AdcInfoInt[i].Status,     AdcInfo[i].Status);
      strcpy(AdcInfoInt[i].Facility,   AdcInfo[i].Facility);
      strcpy(AdcInfoInt[i].Option,     AdcInfo[i].Option);

      AdcInfoInt[i].Min      = AdcInfo[i].Min;
      AdcInfoInt[i].Ref      = AdcInfo[i].Ref;
      AdcInfoInt[i].Max      = AdcInfo[i].Max;
      AdcInfoInt[i].OptValue = AdcInfo[i].OptValue;

      sprintf(temp, "/setup/chimney%d.txt", i);
      fp = fopen(temp, "r");
      if ( fp == NULL )
      {  // 파일이 없음 ==> 파일을 생성함
         sprintf(temp, "echo \"0x00\" > /setup/chimney%d.txt", i);
         system(temp);
         AdcInfoInt[i].Chimney = 0x00;
      }
      else
      {  // 파일이 있음
         fscanf(fp, "%s", temp);
         fclose(fp);

         RemoveQutation(temp, temp1, strlen(temp));
         AdcInfoInt[i].Chimney = (int)strtol(temp1, NULL, 16);
      }

      sprintf(temp, "/setup/pcode%d.txt", i);
      fp = fopen(temp, "r");

      for(j = 0;  j < MAX_SS;  j++)
         strcpy(AdcInfoInt[i].PFacility[j], "\"null\"");

      if ( fp == NULL )
      {  // 파일이 없음 ==> 파일을 생성함
         memset(temp1, 0x00, sizeof(temp1));
         strcpy(temp1, "\"null\"");
         sprintf(temp, "echo '%s;%s;%s;%s;%s;%s;%s;%s' > /setup/pcode%d.txt", temp1, temp1, temp1, temp1, temp1, temp1, temp1, temp1, i);
         system(temp);
      }
      else
      {  // 파일이 있음
         fscanf(fp, "%s", temp);
         sscanf(temp, "%[^;];%[^;];%[^;];%[^;]", AdcInfoInt[i].PFacility[0], AdcInfoInt[i].PFacility[1], AdcInfoInt[i].PFacility[2], AdcInfoInt[i].PFacility[3],
                AdcInfoInt[i].PFacility[4], AdcInfoInt[i].PFacility[5], AdcInfoInt[i].PFacility[6], AdcInfoInt[i].PFacility[7] );
         fclose(fp);
      }
      if(strcmp(AdcInfo[i].Type, "\"null\"") != 0)
         printf("Additional Info[%2d] : 0x%X, %s, %s, %s, %s, %s, %s, %s, %s\n", i, AdcInfoInt[i].Chimney, AdcInfoInt[i].PFacility[0], AdcInfoInt[i].PFacility[1], 
                AdcInfoInt[i].PFacility[2], AdcInfoInt[i].PFacility[3], AdcInfoInt[i].PFacility[4], AdcInfoInt[i].PFacility[5],
                AdcInfoInt[i].PFacility[6], AdcInfoInt[i].PFacility[7]);
   }

   //--------------------------------------------------------------------------------------------------------
   ticks = time(NULL) + TIMEGAP;	// (KST)
   lt = localtime(&ticks);
   YearDateTime[0] = (lt->tm_year + 1900) / 100;
   if ( (lt->tm_year + 1900) >= 2000)
   {
      YearDateTime[1] = (lt->tm_year + 1900) - 2000;
   }
   else
   {
      YearDateTime[1] = (lt->tm_year + 1900) - 1900;
   }

   YearDateTime[2] = lt->tm_mon + 1;
   YearDateTime[3] = lt->tm_mday;
   YearDateTime[4] = lt->tm_hour;
   YearDateTime[5] = lt->tm_min;
   YearDateTime[6] = lt->tm_sec;
   printf("YearDateTime[0..6] = %d,%d,%d,%d,%d,%d,%d\n", YearDateTime[0], YearDateTime[1], YearDateTime[2], 
          YearDateTime[3], YearDateTime[4], YearDateTime[5], YearDateTime[6]);
   //--------------------------------------------------------------------------------------------------------
   memset(tempCom, 0, sizeof(tempCom));
   RemoveQutation(ComCode, tempCom, sizeof(ComCode));
   memset(tempSmoke, 0, sizeof(tempSmoke));

   Check_Channel_Range();

   for(i = 0;  i < MAX_SS;  i++)
      strcpy(tempSmoke[i], "null");

   idx = 0;
   for(i = 0;  i < MAX_CHIM;  i++)
   {
      char  tempSM[6];

      RemoveQutation(SmokeStack[i], tempSM, 6);
      for(j = 0;  j < MAX_CHIM;  j++)
      {
         if(strncmp(tempSM, tempSmoke[j], 3) == 0)
            break;

         if(strcmp(tempSmoke[j], "null") == 0)
         {
            strcpy(tempSmoke[idx], tempSM);
            idx++;
            break;
         }
      }
   }
   printf("Real SmokeStack = ");
   for(i = 0;  i < MAX_CHIM;  i++)
   {
      if(strcmp(tempSmoke[i], "null") == 0)
         break;

      printf("%s ", tempSmoke[i]);
   }
   printf("\n");
   //--------------------------------------------------------------------------------------------------------
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(i == 0)        sprintf(filename, "/setup/startdly.txt");
      else              sprintf(filename, "/setup/startdly%d.txt", i);

      fp = fopen(filename, "r");
   
      if ( fp == NULL )
      {  // 파일이 없음 ==> 파일을 생성함
         printf("/setup/startdly.txt 파일이 없어 생성함\n");
         sprintf(temp, "echo 30 > %s", filename);
         system(temp);
         StartDely[i] = 30;
      }
      else
      {  // 파일이 있음
         fscanf(fp, "%s", temp);
         StartDely[i] = atoi(temp);
         fclose(fp);
      }

      startcnt[i] = StartDely[i] / 5;
      printf("StartDely[%d] = %d\n", i, StartDely[i]);
   }
   //--------------------------------------------------------------------------------------------------------
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(i == 0)        sprintf(filename, "/setup/stopdly.txt");
      else              sprintf(filename, "/setup/stopdly%d.txt", i);

      fp = fopen(filename, "r");
   
      if ( fp == NULL )
      {  // 파일이 없음 ==> 파일을 생성함
         printf("/setup/stopdly.txt 파일이 없어 생성함\n");
         sprintf(temp, "echo 30 > %s", filename);
         system(temp);
         StopDely[i] = 30;
      }
      else
      {  // 파일이 있음
         fscanf(fp, "%s", temp);
         StopDely[i] = atoi(temp);
         fclose(fp);
      }

      stopcnt[i] = StopDely[i] / 5;
      printf("StopDely[%d] = %d\n", i, StopDely[i]);
   }
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/lcdtype.txt", "r");
   if ( fp != NULL )
   {  // 파일이 있음
      fscanf(fp, "%s", temp);
      LCDType = atoi(temp);
      fclose(fp);
   }
   printf("LCDType = %d\n", LCDType);

   fp = fopen("/setup/gwtype.txt", "r");
   if ( fp != NULL )
   {  // 파일이 있음
      fscanf(fp, "%s", temp);
      GW_Type = (int)strtol(temp, NULL, 16);
      fclose(fp);
   }
   printf("Gateway Type = %d\n", GW_Type);
   //--------------------------------------------------------------------------------------------------------
   for(i = 0;  i < MAX_SS;  i++)
   {
      if(i == 0)        sprintf(filename, "/setup/transtime.txt");
      else              sprintf(filename, "/setup/transtime%d.txt", i);

      fp = fopen(filename, "r");
   
      if ( fp == NULL )
      {  // 파일이 없음 ==> 파일을 생성함
         printf("/setup/transtime.txt 파일이 없어 생성함\n");
         sprintf(temp, "echo 9999 > %s", filename);
         system(temp);
         TransTime[i] = 9999;
      }
      else
      {  // 파일이 있음
         fscanf(fp, "%s", temp);
         TransTime[i] = atoi(temp);
         fclose(fp);
      }
      printf("TransTime[%d] = %d\n", i, TransTime[i]);
   }
   //--------------------------------------------------------------------------------------------------------
   fp = fopen("/setup/password.txt", "r");
   if ( fp == NULL )
   {  // 파일이 없음 ==> 파일을 생성함
      printf("/setup/password.txt 파일이 없어 생성함\n");
      system("echo 1111111111 > /setup/password.txt");
      strcpy(PassWD, "1111111111");
   }
   else
   {  // 파일이 있음
      memset(PassWD, 0, sizeof(PassWD));
      fscanf(fp, "%s", PassWD);
      fclose(fp);
   }
   printf("PassWD = %s\n", PassWD);
   //--------------------------------------------------------------------------------------------------------
   for ( i = 0; i < 32; i++ ) HashCode[i] = 0x00;

   fp = fopen("/root/hash.txt", "r");
   if ( fp != NULL )
   {
      if (fgets(temp, 128, fp) != NULL)
      {
         uint8_t	msb;
         uint8_t	lsb;

         printf("hash = %s\n", temp);
         for ( i = 0; i < 32; i++ )
         {
            msb = AsctoMsb(temp[(i * 2) + 0]);
            lsb = AsctoLsb(temp[(i * 2) + 1]);
            HashCode[i] = (msb | lsb);
         }
      }
      fclose(fp);
   }
   printf("HashCode : ");
   for ( i = 0; i < 32; i++ ) printf("0x%02x,", HashCode[i]);
   printf("\n");
   //--------------------------------------------------------------------------------------------------------
   // 네트워크 설정
   //--------------------------------------------------------------------------------------------------------
   //DHCPFlag = 1;
   if ( DHCPFlag )
   {
      int fd;

      printf("MAIN:udhcpc\n");

      fd = open("/var/run/udhcpc.eth0.pid", O_RDONLY);

      if(fd < 0) // not runnig DHCP
      {
         system(" udhcpc -R -n -p /var/run/udhcpc.eth0.pid -i eth0");
      }
      else // DHCP aleady running
      {
         printf("MAIN:udhcpc aleady running \n");
         close(fd);
      }
      //system("killall -9 udhcpc");
      //sleep(1);
      //system(" udhcpc -R -n -p /var/run/udhcpc.eth0.pid -i eth0");
   }
   else
   {
      fp = fopen("/setup/macaddr.txt", "r");
      if ( fp != NULL )
      {
         char     temp1[10], temp2[10], temp3[10], temp4[10], temp5[10], temp6[10];
         uint8_t  mac1, mac2, mac3, mac4, mac5, mac6;

         fscanf(fp, "%s", temp);
         sscanf(temp, "%[^;];%[^;];%[^;];%[^;];%[^;];%[^;];%[^;];%[^;];%[^;]", 
                temp1, temp2, temp3, temp4, temp5, temp6 );
         mac1 = strtol(temp1, NULL, 16);
         mac2 = strtol(temp2, NULL, 16);
         mac3 = strtol(temp3, NULL, 16);
         mac4 = strtol(temp4, NULL, 16);
         mac5 = strtol(temp5, NULL, 16);
         mac6 = strtol(temp6, NULL, 16);
         fclose(fp);

         system("sudo ifconfig eth0 down");
         sprintf(temp, "sudo ifconfig eth0 hw ether %x:%x:%x:%x:%x:%x", mac1, mac2, mac3, mac4, mac5, mac6);
         printf("%s\n", temp);
         system(temp);
         system("sudo ifconfig eth0 up");
      }

      printf("MAIN:ifconfig eth0 %d.%d.%d.%d\n", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
      sprintf(temp, "ifconfig eth0 %d.%d.%d.%d", IPAddr[0], IPAddr[1], IPAddr[2], IPAddr[3]);
      system(temp);
      
      printf("MAIN:ifconfig eth0 netmask %d.%d.%d.%d\n", NetMask[0], NetMask[1], NetMask[2], NetMask[3]);
      sprintf(temp, "ifconfig eth0 netmask %d.%d.%d.%d", NetMask[0], NetMask[1], NetMask[2], NetMask[3]);
      system(temp);
      
      printf("MAIN:route add default gw %d.%d.%d.%d\n", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
      sprintf(temp, "route add default gw %d.%d.%d.%d", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
      system(temp);
   }
   //--------------------------------------------------------------------------------------------------------
   // Rep5Sec[60], Rep5Min[6], Rep30Min 초기화
   //--------------------------------------------------------------------------------------------------------
   pre_make_data();
   clean_5sec_data();

   for ( i = 0;  i < 6;  i++ )
   {
      for ( ch = 0; ch < MAX_CH; ch++ )
      {
         Rep5Min[i].Status[ch].State = 4;          // 자료상태 = 전원단절, 가동상태 = 미가동, 측정값 = 0
         Rep5Min[i].Status[ch].Operation = 0xFF;
         if(CHInfo[ch].CKind == 0 && CHInfo[ch].CType == 4 )   // 배출시설이면서 측정항목이 대표전류
            Rep5Min[i].Status[ch].PStatus = 1;  // 방지정상
         else
            Rep5Min[i].Status[ch].PStatus = 3;  // 해당없음
		}
      Clear_TransData(i);
   }
   Clear_TransInfo( );

   ticks2 = time(NULL) + TIMEGAP;               // (KST)
   ticks1 = ticks2 - (ticks2 % 1800);           // 00, 30분으로 설정
   if(ticks1 <= (ticks2 - 300))
   {
      while(1)
      {
         lt_start = localtime(&ticks1);         // (KST)
         if(GW_Type >= 0x80)
         {
            if((lt_start->tm_min%5) == 0)
            {
               int         chk_flag;
               REPORTData  *repdata;

               for(idx = 0;  idx < MAX_SS;  idx++)
               {
                  if(strcmp(tempSmoke[idx], "null") == 0)
                     continue;

                  ch = (lt_start->tm_min%30)/5;
                  repdata = &ChimData[idx].Rep5Min[ch];
                  sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], lt_start->tm_mon + 1, lt_start->tm_mday, Calc_0_287(lt_start->tm_hour, lt_start->tm_min));
                  printf("MAIN:filename = %s\n", filename);
                  fp = fopen(filename, "r");
                  if ( fp != NULL )
                  {
                     lines = fgets(temp, 64, fp);
                     lines = fgets(temp, 64, fp);

                     while (!feof(fp))
                     {
                        lines = fgets(temp, 64, fp);
                        if (lines != NULL)
                        {
                           char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                           char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                           // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                           sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                           chk_flag = 0;
                           for(i = 0;  i < MAX_CH;  i++)
                           {
                              if(strncmp(temp1, &AdcInfoInt[i].Facility[1], 5) == 0 && strncmp(temp4, &AdcInfoInt[i].Type[1], 1) == 0)
                              {
                                 chk_flag = 1;
                                 strncpy(repdata->Status[i].FacCode,  temp1, 5);    // 시설코드
                                 strncpy(repdata->Status[i].PFacCode, temp2, 5);    // 방지시설코드

                                 repdata->Status[i].State     = atoi(temp5);        // 자료상태
                                 repdata->Status[i].Operation = atoi(temp6);        // 가동상태
                                 repdata->Status[i].Value     = atof(temp3)*10;     // 측정값
                                 repdata->Status[i].PStatus   = atoi(temp7);        // 방지시설정상여부

                                 printf("5Min Restore : CH[%d] -> %d, %d, 방지상태=%d, %s, %s, 값=%d\n",
                                     i, repdata->Status[i].State, repdata->Status[i].Operation, repdata->Status[i].PStatus, repdata->Status[i].FacCode,
                                     repdata->Status[i].PFacCode, repdata->Status[i].Value);
                              }
                           }

                           if(chk_flag == 0)
                           {
                              if(strncmp(temp1, &EInfoInt[idx].Facility[1],  5) == 0 && 
                                 strncmp(temp2, &EInfoInt[idx].PFacility[idx][1], 5) == 0 && temp4[0] == 'A')
                              {
                                 strncpy(E5Min[idx][ch].Status.FacCode,  temp1, 5);    // 시설코드
                                 strncpy(E5Min[idx][ch].Status.PFacCode, temp2, 5);    // 방지시설코드
                           
                                 E5Min[idx][ch].Status.State     = atoi(temp5);        // 자료상태
                                 E5Min[idx][ch].Status.Operation = atoi(temp6);        // 가동상태
                                 E5Min[idx][ch].Status.Value     = atof(temp3)*10;     // 측정값
                                 E5Min[idx][ch].Status.PStatus   = atoi(temp7);        // 방지시설정상여부
                           
                                 printf("5Min Restore : TR-E  -> %d, %d, 방지상태=%d, %s, %s, 값=%d\n", E5Min[idx][ch].Status.State, 
                                        E5Min[idx][ch].Status.Operation, E5Min[idx][ch].Status.PStatus, E5Min[idx][ch].Status.FacCode, 
                                        E5Min[idx][ch].Status.PFacCode, E5Min[idx][ch].Status.Value);
                              }
                              else if(strncmp(temp1, &FInfoInt[idx].Facility[1],  5) == 0 && temp4[0] == 'A')
                              {
                                 strncpy(F5Min[idx][ch].Status.FacCode,  temp1, 5);    // 시설코드
                                 strncpy(F5Min[idx][ch].Status.PFacCode, temp2, 5);    // 방지시설코드
                              
                                 F5Min[idx][ch].Status.State     = atoi(temp5);        // 자료상태
                                 F5Min[idx][ch].Status.Operation = atoi(temp6);        // 가동상태
                                 F5Min[idx][ch].Status.Value     = atof(temp3)*10;     // 측정값
                                 F5Min[idx][ch].Status.PStatus   = atoi(temp7);        // 방지시설정상여부
                              
                                 printf("5Min Restore : TR-F  -> %d, %d, 방지상태=%d, %s, %s, 값=%d\n", F5Min[idx][ch].Status.State, 
                                        F5Min[idx][ch].Status.Operation, F5Min[idx][ch].Status.PStatus, F5Min[idx][ch].Status.FacCode, 
                                        F5Min[idx][ch].Status.PFacCode, F5Min[idx][ch].Status.Value);
                              }
                              else if(strncmp(temp1, &PInfoInt[idx].Facility[1],  5) == 0 && temp4[0] == 'A')
                              {
                                 strncpy(P5Min[idx][ch].Status.FacCode,  temp1, 5);    // 시설코드
                                 strncpy(P5Min[idx][ch].Status.PFacCode, temp2, 5);    // 방지시설코드
                              
                                 P5Min[idx][ch].Status.State     = atoi(temp5);        // 자료상태
                                 P5Min[idx][ch].Status.Operation = atoi(temp6);        // 가동상태
                                 P5Min[idx][ch].Status.Value     = atof(temp3)*10;     // 측정값
                                 P5Min[idx][ch].Status.PStatus   = atoi(temp7);        // 방지시설정상여부
                              
                                 printf("5Min Restore : TR-P  -> %d, %d, 방지상태=%d, %s, %s, 값=%d\n", P5Min[idx][ch].Status.State, 
                                        P5Min[idx][ch].Status.Operation, P5Min[idx][ch].Status.PStatus, P5Min[idx][ch].Status.FacCode, 
                                        P5Min[idx][ch].Status.PFacCode, P5Min[idx][ch].Status.Value);
                              }
                           }
                        }
                     }
                     fclose(fp);

                     //make_5min_Tdata((lt_start->tm_min%30)/5, Calc_0_287(lt_start->tm_hour, lt_start->tm_min));
                  }
               }
            }
         }
         else
         {
            if((lt_start->tm_min%5) == 0)
            {
               int         chk_flag;
               REPORTData  *repdata;

               for(idx = 0;  idx < MAX_SS;  idx++)
               {
                  if(strcmp(tempSmoke[idx], "null") == 0)
                     continue;

                  ch = (lt_start->tm_min%30)/5;
                  repdata = &Rep5Min[ch];
                  sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], lt_start->tm_mon + 1, lt_start->tm_mday, Calc_0_287(lt_start->tm_hour, lt_start->tm_min));
                  printf("MAIN:filename = %s\n", filename);
                  fp = fopen(filename, "r");
                  if ( fp != NULL )
                  {
                     lines = fgets(temp, 64, fp);
                     lines = fgets(temp, 64, fp);

                     while (!feof(fp))
                     {
                        lines = fgets(temp, 64, fp);
                        if (lines != NULL)
                        {
                           char  temp1[10] = {0}, temp2[10] = {0}, temp3[10] = {0};
                           char  temp4[10] = {0}, temp5[10] = {0}, temp6[10] = {0}, temp7[10] = {0};

                           // 시설코드, 방지시설코드, 측정값, 측정항목, 자료상태, 가동상태, 방지시설정상여부
                           sscanf(temp, "%[^,],%[^,],%[^,],%[^,],%[^,],%[^,],%[^,]", temp1, temp2, temp3, temp4, temp5, temp6, temp7); 
                           chk_flag = 0;
                           for(i = FirstCH[idx];  i < LastCH[idx];  i++)
                           {
                              if(strncmp(temp1, &AdcInfo[i].Facility[1], 5) == 0 && strncmp(temp4, &AdcInfo[i].Type[1], 1) == 0)
                              {
                                 chk_flag = 1;
                                 strncpy(repdata->Status[i].FacCode,  temp1, 5);    // 시설코드
                                 strncpy(repdata->Status[i].PFacCode, temp2, 5);    // 방지시설코드

                                 repdata->Status[i].State     = atoi(temp5);        // 자료상태
                                 repdata->Status[i].Operation = atoi(temp6);        // 가동상태
                                 repdata->Status[i].Value     = atof(temp3)*10;     // 측정값
                                 repdata->Status[i].PStatus   = atoi(temp7);        // 방지시설정상여부

                                 printf("5Min Restore : CH[%d] -> %d, %d, 방지상태=%d, %s, %s, 값=%d\n",
                                     i, repdata->Status[i].State, repdata->Status[i].Operation, repdata->Status[i].PStatus, repdata->Status[i].FacCode,
                                     repdata->Status[i].PFacCode, repdata->Status[i].Value);
                              }
                           }

                           if(chk_flag == 0)
                           {
                              if(strncmp(temp1, &EInfo[idx].Facility[1],  5) == 0 && 
                                 strncmp(temp2, &EInfo[idx].PFacility[1], 5) == 0 && temp4[0] == 'A')
                              {
                                 strncpy(E5Min[idx][ch].Status.FacCode,  temp1, 5);    // 시설코드
                                 strncpy(E5Min[idx][ch].Status.PFacCode, temp2, 5);    // 방지시설코드
                           
                                 E5Min[idx][ch].Status.State     = atoi(temp5);        // 자료상태
                                 E5Min[idx][ch].Status.Operation = atoi(temp6);        // 가동상태
                                 E5Min[idx][ch].Status.Value     = atof(temp3)*10;     // 측정값
                                 E5Min[idx][ch].Status.PStatus   = atoi(temp7);        // 방지시설정상여부
                           
                                 printf("5Min Restore : TR-E  -> %d, %d, 방지상태=%d, %s, %s, 값=%d\n", E5Min[idx][ch].Status.State, 
                                        E5Min[idx][ch].Status.Operation, E5Min[idx][ch].Status.PStatus, E5Min[idx][ch].Status.FacCode, 
                                        E5Min[idx][ch].Status.PFacCode, E5Min[idx][ch].Status.Value);
                              }
                              else if(strncmp(temp1, &FInfo[idx].Facility[1],  5) == 0 && temp4[0] == 'A')
                              {
                                 strncpy(F5Min[idx][ch].Status.FacCode,  temp1, 5);    // 시설코드
                                 strncpy(F5Min[idx][ch].Status.PFacCode, temp2, 5);    // 방지시설코드
                              
                                 F5Min[idx][ch].Status.State     = atoi(temp5);        // 자료상태
                                 F5Min[idx][ch].Status.Operation = atoi(temp6);        // 가동상태
                                 F5Min[idx][ch].Status.Value     = atof(temp3)*10;     // 측정값
                                 F5Min[idx][ch].Status.PStatus   = atoi(temp7);        // 방지시설정상여부
                              
                                 printf("5Min Restore : TR-F  -> %d, %d, 방지상태=%d, %s, %s, 값=%d\n", F5Min[idx][ch].Status.State, 
                                        F5Min[idx][ch].Status.Operation, F5Min[idx][ch].Status.PStatus, F5Min[idx][ch].Status.FacCode, 
                                        F5Min[idx][ch].Status.PFacCode, F5Min[idx][ch].Status.Value);
                              }
                              else if(strncmp(temp1, &PInfo[idx].Facility[1],  5) == 0 && temp4[0] == 'A')
                              {
                                 strncpy(P5Min[idx][ch].Status.FacCode,  temp1, 5);    // 시설코드
                                 strncpy(P5Min[idx][ch].Status.PFacCode, temp2, 5);    // 방지시설코드
                              
                                 P5Min[idx][ch].Status.State     = atoi(temp5);        // 자료상태
                                 P5Min[idx][ch].Status.Operation = atoi(temp6);        // 가동상태
                                 P5Min[idx][ch].Status.Value     = atof(temp3)*10;     // 측정값
                                 P5Min[idx][ch].Status.PStatus   = atoi(temp7);        // 방지시설정상여부
                              
                                 printf("5Min Restore : TR-P  -> %d, %d, 방지상태=%d, %s, %s, 값=%d\n", P5Min[idx][ch].Status.State, 
                                        P5Min[idx][ch].Status.Operation, P5Min[idx][ch].Status.PStatus, P5Min[idx][ch].Status.FacCode, 
                                        P5Min[idx][ch].Status.PFacCode, P5Min[idx][ch].Status.Value);
                              }
                           }
                        }
                     }
                     fclose(fp);

                     //make_5min_Tdata((lt_start->tm_min%30)/5, Calc_0_287(lt_start->tm_hour, lt_start->tm_min));
                  }
               }
            }
         }
         ticks1 += 60;   // 1ºÐ Ao°¡
         if(ticks1 > (ticks2 - 300))
            break;
      }
   }

   for(ch = 0;  ch < MAX_CH;  ch++)
   {
      Rep30Min.Status[ch].State = 4;               // 자료상태 = 전원단절, 가동상태 = 미가동, 측정값 = 0
      Rep30Min.Status[ch].Operation = 0;
      Rep30Min.Status[ch].Value = 0;
   }
   //--------------------------------------------------------------------------------------------------------
   // data5min, data30min 초기화
   //--------------------------------------------------------------------------------------------------------
   memset(&data5min,  0x00, sizeof(data5min));
   memset(&data30min, 0x00, sizeof(data30min));

   memset(&data5minA,  0x00, sizeof(data5minA));
   memset(&data30minA, 0x00, sizeof(data30minA));

   memset(&data5minS,  0x00, sizeof(data5minS));
   memset(&data30minS, 0x00, sizeof(data30minS));

   memset(&data5minU,  0x00, sizeof(data5minU));
   memset(&data30minU, 0x00, sizeof(data30minU));

   memset(&tnoh30min, 0x00, sizeof(tnoh30min));
   memset(&daily5min, 0x00, sizeof(daily5min));
   memset(&daily30min,0x00, sizeof(daily30min));
   //--------------------------------------------------------------------------------------------------------
   for( ch = 0; ch < MAX_CH; ch++ )
   {
      Eoffon[ch] = 288;	// 배출시설 가동시작 시점 (초기설정 알수없음:288)
      Ponoff[ch] = 288;	// 방지시설 가동중지 시점 (초기설정 알수없음:288)
      ErunPrvs[ch] = 2;	// 배출시설 이전가동상태  (초기설정 알수없음:2)
      ErunCurr[ch] = 2;	// 배출시설 현재가동상태  (초기설정 알수없음:2)
      PrunPrvs[ch] = 2;	// 방지시설 이전가동상태  (초기설정 알수없음:2)
      PrunCurr[ch] = 2;	// 방지시설 현재가동상태  (초기설정 알수없음:2)

      for(idx = 0;  idx < MAX_SS;  idx++)
      {
         ChimData[idx].Eoffon[ch] = 288; // 배출시설 가동시작 시점 (초기설정 알수없음:288)
         ChimData[idx].Ponoff[ch] = 288; // 방지시설 가동중지 시점 (초기설정 알수없음:288)
         ChimData[idx].ErunPrvs[ch] = 2; // 배출시설 이전가동상태  (초기설정 알수없음:2)
         ChimData[idx].ErunCurr[ch] = 2; // 배출시설 현재가동상태  (초기설정 알수없음:2)
         ChimData[idx].PrunPrvs[ch] = 2; // 방지시설 이전가동상태  (초기설정 알수없음:2)
         ChimData[idx].PrunCurr[ch] = 2; // 방지시설 현재가동상태  (초기설정 알수없음:2)
      }
   }

   for(ch = 0;  ch < MAX_SS;  ch++)
   {
      TEoffon[ch] = 288;
      TFoffon[ch] = 288;
      TPoffon[ch] = 288;
      TEonoff[ch] = 288;
      TFonoff[ch] = 288;
      TPonoff[ch] = 288;
      TEErunPrvs[ch] = 2;
      TFErunPrvs[ch] = 2;
      TPErunPrvs[ch] = 2;
      TEErunCurr[ch] = 2;
      TFErunCurr[ch] = 2;
      TPErunCurr[ch] = 2;
      TEPrunPrvs[ch] = 2;
      TFPrunPrvs[ch] = 2;
      TPPrunPrvs[ch] = 2;
      TEPrunCurr[ch] = 2;
      TFPrunCurr[ch] = 2;
      TPPrunCurr[ch] = 2;
   }
   //--------------------------------------------------------------------------------------------------------
   // 전원단절구간자료 생성
   //--------------------------------------------------------------------------------------------------------
   // Check validation of datetime.txt file
   fp = fopen("/alive/datetime.txt", "r");
   if ( fp != NULL )
   {
      if (fgets(temp, 64, fp) != NULL)
      {
         fclose(fp);
         printf("/alive/datetime.txt = %s\n", temp);
         memset(&cur_time, 0, sizeof(cur_time));
         strptime(temp, "%Y-%m-%d %H:%M:%S", &cur_time);
         ticks1 = mktime(&cur_time);      // (KST)
         lt_start = localtime(&ticks1); // (KST)

         if ((lt_start->tm_year+1900) == 1970 && (lt_start->tm_mon+1) == 1 && lt_start->tm_mday == 1)
         {
            printf("Invalid Date & Time\n");
            system("sudo rm /alive/datetime.txt");
            sleep(2);
         }
      }
      else
         fclose(fp);
   }

   fp = fopen("/alive/datetime.txt", "r");
   if ( fp != NULL )
   {
      //----------------------------------------------------------------------------------------------------------------------
      printf("MAIN:전원단절구간자료 BUFFER 및 FILE에 생성\n");		// 예)"2023-11-02 00:05:00" ~ 현재시간까지 메모리 및 FILE에 생성함
      //----------------------------------------------------------------------------------------------------------------------
      if (fgets(temp, 64, fp) != NULL)
      {
         fclose(fp);
         printf("/alive/datetime.txt = %s\n", temp);
         memset(&cur_time, 0, sizeof(cur_time));
         strptime(temp, "%Y-%m-%d %H:%M:%S", &cur_time);
         ticks1 = mktime(&cur_time);      // (KST)
         lt_start = localtime(&ticks1); // (KST)
         ticks2 = time(NULL) + TIMEGAP;   // (KST)

         if(ticks1 < ticks2)
         {
            if(ticks2 - ticks1 >= 259200) // 시간차가 72시간 이상?
               ticks1 = ticks2 - 259200;

            ticks1 -= (ticks1 % 60);      // 00초로
            lt_start = localtime(&ticks1);

            pre_make_data();
            for(i = 0;  i < 6;  i++)
               Clear_TransData(i);

            while (1)
            {
               if(GW_Type >= 0x80)
                  Make_PowerCut_DataN(ticks1, ticks2, 1);
               else
                  Make_PowerCut_Data(ticks1, ticks2, 1);

               ticks1 += 60;	// 5분 추가
               lt_start = localtime(&ticks1);
               ticks2 = time(NULL) + TIMEGAP;	// (KST)

               if ( ticks1 >= ticks2 )
               {
                  lt_end = localtime(&ticks2);
                  printf("MAIN:END:Creat FILE 5min/30min:%04d-%02d-%02d %02d:%02d:%02d\n", lt_end->tm_year + 1900, lt_end->tm_mon + 1, lt_end->tm_mday, lt_end->tm_hour, lt_end->tm_min, lt_end->tm_sec);
                  break;
               }
            }
         }
      }
      else
      {
         printf("MAIN:전원단절구간 생성 실패(파일 읽기 실패)\n");
         fclose(fp);
      }
   }
   else
   {	// 게이트웨이가 처음으로 동작함 ==> 전원단절구간자료 생성할 필요없음
      printf("MAIN:전원단절구간 없음 (파일 없음)\n");
   }

   //----------------------------------------------------------------------------------------------------------------------
   //return 0;
   //----------------------------------------------------------------------------------------------------------------------
   //----------------------------------------------------------------------------------------------------------------------
   // TOFH 생성
   //----------------------------------------------------------------------------------------------------------------------
   //----------------------------------------------------------------------------------------------------------------------
   // tofhFIV[12][31], tofhHAF[12][31] 초기화
   //----------------------------------------------------------------------------------------------------------------------
   memset(&tofhFIV, 0, sizeof(tofhFIV));
   memset(&tofhHAF, 0, sizeof(tofhHAF));

   for(idx = 0;  idx < MAX_SS;  idx++)
   {
      for ( i = 0; i < 12; i++ )
      {
         for ( j = 0; j < 31; j++ )
         {
            Clear_tofhFiv(i, j, idx);
            Clear_tofhHaf(i, j, idx);
         }
      }
   }
   //----------------------------------------------------------------------------------------------------------------------
   fp = fopen("/alive/datetime.txt", "r");
   if ( fp != NULL )
   {
      //----------------------------------------------------------------------------------------------------------------------
      printf("MAIN:TOFH 생성\n");		// 예)"2023-11-02 00:05:00" ~ 현재시간까지 메모리에 생성함
      //----------------------------------------------------------------------------------------------------------------------
      if (fgets(temp, 64, fp) != NULL)
      {
         fclose(fp);
         printf("/alive/datetime.txt = %s\n", temp);
         memset(&cur_time, 0, sizeof(cur_time));
         strptime(temp, "%Y-%m-%d %H:%M:%S", &cur_time);
         ticks1 = mktime(&cur_time);      // (KST)
         lt_start = localtime(&ticks1);   // (KST)
         ticks2 = time(NULL) + TIMEGAP;// (KST)

         if(ticks1 < ticks2)
         {
            time_t ticks_start;

            if(ticks2 - ticks1 >= 259200) // 시간차가 72시간 이상?
               ticks1 = ticks2 - 259200;

            ticks1 -= (ticks1 % 60);      // 00초로
            lt_start = localtime(&ticks1);
            ticks_start = ticks1;

            while (ticks1 <= ticks2)
            {  // TOFH 생성 (5분자료, 30분자료)
               if ( lt_start->tm_hour == 0 && lt_start->tm_min == 0)
               {  // 일일마감자료 생성 요청
                  daily_process(ticks1);
               }

               if ( (lt_start->tm_min % 5) == 4 ) // 4,9,14,19,24,29,34,39,44,49,54,59 분
               {
                  printf("MAIN: Creat tofhFIV/tofhHAF:%04d-%02d-%02d %02d:%02d:%02d\n", lt_start->tm_year + 1900, lt_start->tm_mon + 1, lt_start->tm_mday, lt_start->tm_hour, lt_start->tm_min - 4, lt_start->tm_sec);
                  i = lt_start->tm_mon + 1 - 1;
                  j = lt_start->tm_mday - 1;
                  
                  for(idx = 0;  idx < MAX_SS;  idx++)
                  {
                     if(strcmp(tempSmoke[idx], "null") == 0)
                        continue;

                     if( ticks_start <= (ticks1 - 300) )
                     {
                        ch = Calc_0_287(lt_start->tm_hour, lt_start->tm_min - 4);
                        tofhFIV[idx][i][j].Process = '0';
                        sprintf(tofhFIV[idx][i][j].Year, "%04d%02d%02d", lt_start->tm_year + 1900, lt_start->tm_mon + 1, lt_start->tm_mday);
                        tofhFIV[idx][i][j].Count += 1;
                        sprintf(tofhFIV[idx][i][j].Data[ch].Time, "%02d%02d", lt_start->tm_hour, lt_start->tm_min - 4);
                     }

                     if( ((lt_start->tm_min%30) == 29) && ticks_start <= (ticks1 - 1800))
                     {
                        ch = Calc_0_47(lt_start->tm_hour, lt_start->tm_min -29);
                        tofhHAF[idx][i][j].Process = '0';
                        sprintf(tofhHAF[idx][i][j].Year, "%04d%02d%02d", lt_start->tm_year + 1900, lt_start->tm_mon + 1, lt_start->tm_mday);
                        tofhHAF[idx][i][j].Count += 1;
                        sprintf(tofhHAF[idx][i][j].Data[ch].Time, "%02d%02d", lt_start->tm_hour, lt_start->tm_min - 29);
                     }
                  }
               }

               ticks1 += 60;	// 5분 추가
               lt_start = localtime(&ticks1);
               ticks2 = time(NULL) + TIMEGAP;	// (KST)

               if ( ticks1 > ticks2 )
               {
                  lt_end = localtime(&ticks2);
                  printf("MAIN:END Creat tofhFIV/tofhHAF:%04d-%02d-%02d %02d:%02d:%02d\n", lt_end->tm_year + 1900, lt_end->tm_mon + 1, lt_end->tm_mday, lt_end->tm_hour, lt_end->tm_min, lt_end->tm_sec);
                  break;
               }
            }
         }
      }
      else
      {
         printf("MAIN:TOFH 생성 실패(파일 읽기 실패)\n");
         fclose(fp);
      }

      //----------------------------------------------------------------------------------------------------------------------
      // tofhFIV[12][31], tofhHAF[12][31] 출력 => FILE에 저장
      //----------------------------------------------------------------------------------------------------------------------
      for ( i = 0; i < 12; i++ )
      {
         for ( j = 0; j < 31; j++ )
         {
            //printf("MAIN:tofhFIV[%d][%d].Year = %s, tofhFIV[%d][%d].Count = %d\n", i, j, &tofhFIV[i][j].Year, i, j, tofhFIV[i][j].Count);

            for(idx = 0;  idx < MAX_SS;  idx++)
            {
               if(strcmp(tempSmoke[idx], "null") == 0)
                  continue;

               sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[idx], i + 1, j + 1);	// filename ==> "/tofhF/01/01/tofhF.txt"
               fp = fopen(filename, "r");
               if ( fp != NULL )
               {
                  lines = fgets(temp, 64, fp);     // Process
                  lines = fgets(temp, 64, fp);     // Year
                  if(strncmp(temp, "        ", 8) != 0 && strncmp(tofhFIV[idx][i][j].Year, "        ", 8) == 0)
                     strncpy(tofhFIV[idx][i][j].Year, temp, 8);

                  lines = fgets(temp, 64, fp);     // Count

                  for ( ch = 0; ch < 288; ch++ )
                  {
                     lines = fgets(temp, 64, fp);  // HHMM
                     if(strncmp(temp, tofhFIV[idx][i][j].Data[ch].Time, 4) != 0)
                     {
                        if(strncmp(temp, "HHMM", 4) != 0 && strncmp(tofhFIV[idx][i][j].Data[ch].Time, "HHMM", 4) == 0)
                        {
                           strncpy(tofhFIV[idx][i][j].Data[ch].Time, temp, 4);

                           if(tofhFIV[idx][i][j].Process != '0') tofhFIV[idx][i][j].Process = '1';
                           if(tofhFIV[idx][i][j].Count < 288)    tofhFIV[idx][i][j].Count++;
                        }
                     }
                  }
                  fclose(fp);
               }
            }
         }
      }

      for ( i = 0; i < 12; i++ )
      {
         for ( j = 0; j < 31; j++ )
         {
            for(idx = 0;  idx < MAX_SS;  idx++)
            {
               if(strcmp(tempSmoke[idx], "null") == 0)
                  continue;

               if ( tofhFIV[idx][i][j].Process == '0' || tofhFIV[idx][i][j].Process == '1' )
               {
                  printf("MAIN:tofhFIV[%d][%d].Year = %s, tofhFIV[%d][%d].Count = %d\n", i, j, &tofhFIV[idx][i][j].Year, i, j, tofhFIV[idx][i][j].Count);

                  sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[idx], i + 1, j + 1);	// filename ==> "/tofhF/01/01/tofhF.txt"
                  fp = fopen(filename, "w");
                  if ( fp != NULL )
                  {
                     sprintf(temp, "%c\n%s\n%3d\n", tofhFIV[idx][i][j].Process, tofhFIV[idx][i][j].Year, tofhFIV[idx][i][j].Count);
                     fputs(temp, fp);
                     for ( ch = 0;  ch < 288;  ch++ )
                     {
                        sprintf(temp, "%s\n", &tofhFIV[idx][i][j].Data[ch].Time);
                        fputs(temp, fp);
                     }
                     fclose(fp);
                  }
               }
            }
         }
      }

      //----------------------------------------------------------------------------------------------------------------------
         for ( i = 0; i < 12; i++ )
         {
            for ( j = 0; j < 31; j++ )
            {
               //printf("MAIN:tofhHAF[%d][%d].Year = %s, tofhHAF[%d][%d].Count = %d\n", i, j, &tofhHAF[i][j].Year, i, j, tofhHAF[i][j].Count);
      
               for(idx = 0;  idx < MAX_SS;  idx++)
               {
                  if(strcmp(tempSmoke[idx], "null") == 0)
                     continue;

                  sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[idx], i + 1, j + 1); // filename ==> "/tofhH/01/01/tofhH.txt"
                  fp = fopen(filename, "r");
                  if ( fp != NULL )
                  {
                     lines = fgets(temp, 64, fp);     // Process
                     lines = fgets(temp, 64, fp);     // Year
                     if(strncmp(temp, "        ", 8) != 0 && strncmp(tofhHAF[idx][i][j].Year, "        ", 8) == 0)
                        strncpy(tofhHAF[idx][i][j].Year, temp, 8);
         
                     lines = fgets(temp, 64, fp);     // Count
         
                     for ( ch = 0;  ch < 48;  ch++ )
                     {
                        lines = fgets(temp, 64, fp);  // HHMM
                        if(strncmp(temp, tofhHAF[idx][i][j].Data[ch].Time, 4) != 0)
                        {
                           if(strncmp(temp, "HHMM", 4) != 0 && strncmp(tofhHAF[idx][i][j].Data[ch].Time, "HHMM", 4) == 0)
                           {
                              strncpy(tofhHAF[idx][i][j].Data[ch].Time, temp, 4);
         
                              if(tofhHAF[idx][i][j].Process != '0') tofhHAF[idx][i][j].Process = '1';
                              if(tofhHAF[idx][i][j].Count < 48)     tofhHAF[idx][i][j].Count++;
                           }
                        }
                     }
                     fclose(fp);
                  }
               }
            }
         }
      
         for ( i = 0; i < 12; i++ )
         {
            for ( j = 0; j < 31; j++ )
            {
               for(idx = 0;  idx < MAX_SS;  idx++)
               {
                  if(strcmp(tempSmoke[idx], "null") == 0)
                     continue;

                  if ( tofhHAF[idx][i][j].Process == '0' || tofhHAF[idx][i][j].Process == '1' )
                  {
                     printf("MAIN:tofhHAF[%d][%d].Year = %s, tofhHAF[%d][%d].Count = %d\n", i, j, &tofhHAF[idx][i][j].Year, i, j, tofhHAF[idx][i][j].Count);
         
                     sprintf(filename, "/tofhH/%02d/%02d/tofhH.txt", i + 1, j + 1); // filename ==> "/tofhH/01/01/tofhH.txt"
                     fp = fopen(filename, "w");
                     if ( fp != NULL )
                     {
                        sprintf(temp, "%c\n%s\n%3d\n", tofhHAF[idx][i][j].Process, tofhHAF[idx][i][j].Year, tofhHAF[idx][i][j].Count);
                        fputs(temp, fp);
                        for ( ch = 0;  ch < 48;  ch++ )
                        {
                           sprintf(temp, "%s\n", &tofhHAF[idx][i][j].Data[ch].Time);
                           fputs(temp, fp);
                        }
                        fclose(fp);
                     }
                  }
               }
            }
         }
      }
      else
      {  // 게이트웨이가 처음으로 동작함 ==> 전원단절구간자료 생성할 필요없음
         printf("MAIN:TOFH 없음 (파일 없음)\n");
      }
      
   //----------------------------------------------------------------------------------------------------------------------
   // 과거 30일간 일일마감자료 누락분 만들기
   //----------------------------------------------------------------------------------------------------------------------
   //----------------------------------------------------------------------------------------------------------------------
   fp = fopen("/alive/datetime.txt", "r");
   if ( fp != NULL )
   {
      if (fgets(temp, 64, fp) != NULL)
      {
         fclose(fp);

         ticks = time(NULL) + TIMEGAP;	// (KST)
         lt = localtime(&ticks);
         printf("MAIN:TODAY NOWTIME:%02d-%02d-%02d %02d:%02d:%02d\n", lt->tm_year + 1900 - 2000, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min, lt->tm_sec);
         ticks -= (ticks % 86400);
         lt = localtime(&ticks);
         printf("MAIN:TODAY STARTTIME:%02d-%02d-%02d %02d:%02d:%02d\n", lt->tm_year + 1900 - 2000, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min, lt->tm_sec);
         ticks2 = ticks;

         #if 1
         printf("/alive/datetime.txt = %s\n", temp);
         memset(&cur_time, 0, sizeof(cur_time));
         strptime(temp, "%Y-%m-%d %H:%M:%S", &cur_time);
         ticks1 = mktime(&cur_time);      // (KST)
         lt = localtime(&ticks1);
         printf("MAIN:30DAYS AGOTIME:%02d-%02d-%02d %02d:%02d:%02d\n", lt->tm_year + 1900 - 2000, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min, lt->tm_sec);
         #else
         ticks -= (30 * 86400);
         lt = localtime(&ticks);
         printf("MAIN:30DAYS AGOTIME:%02d-%02d-%02d %02d:%02d:%02d\n", lt->tm_year + 1900 - 2000, lt->tm_mon + 1, lt->tm_mday, lt->tm_hour, lt->tm_min, lt->tm_sec);
         ticks1 = ticks;
         #endif

         if((ticks2 - ticks1) >= (30*86400))
            ticks1 = ticks2 - (30*86400);

      	while(1)
      	{
           if ( ticks1 < ticks2 )
      	   {
               for(idx = 0;  idx < MAX_SS;  idx++)
               {
                  if(strcmp(tempSmoke[idx], "null") == 0)
                     continue;

                  //==================================================================================================================
                  lt_start = localtime(&ticks1);
                  //==================================================================================================================
                  sprintf(filename, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[idx], lt_start->tm_mon + 1, lt_start->tm_mday);
                  fp = fopen(filename, "r");
                  if ( fp == NULL )
                     make_daily_5mim(ticks1, idx);
                  else
                     fclose(fp);
                  //==================================================================================================================
                  sprintf(filename, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[idx], lt_start->tm_mon + 1, lt_start->tm_mday);
                  fp = fopen(filename, "r");
                  if ( fp == NULL )
                     make_daily_30mim(ticks1, idx);
                  else
                     fclose(fp);
               }
               //==================================================================================================================
               ticks1 += (24 * 60 * 60);	// 24시간 추가
               //==================================================================================================================
            }
            else
            {
               break;
            }
         }
      }
      else
         fclose(fp);
   }
   else
   {  // 게이트웨이가 처음으로 동작함 ==> 일일마감자료 생성할 필요없음
      printf("MAIN:TDDH 없음 (파일 없음)\n");
   }

   fp = fopen("/root/reboot.txt", "rw");
   if ( fp != NULL )
   {
      fscanf(fp, "%s", temp);
      fclose(fp);
      printf("Main Reboot Command=%s\n", temp);
      if(temp[0] == '2' || temp[0] == '3')
      {
         filename[0] = temp[0];
         sprintf(temp, "ping -c5 %d.%d.%d.%d > /root/ping.txt", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
         //sprintf(temp, "ping -c5 %s > /root/ping.txt", ServerIP);
         system(temp);

         fp = fopen("/root/ping.txt", "r");
         i = 0;
         while (!feof(fp))
         {
            lines = fgets(temp, 64, fp);
            if (lines != NULL)
            {
               i++;
            }
         }
         fclose(fp);

         if(i <= 4)
         {
            idx = 0;
            printf("No Network Connection\n");

            fp = fopen("/root/rebootcnt.txt", "rw");
            if ( fp != NULL )
            {
               memset(temp, 0, sizeof(temp));
               fscanf(fp, "%s", temp);
               fclose(fp);
               idx = atoi(temp);
            }

            if(++idx < 10)
            {
               sprintf(temp, "echo %d > /root/rebootcnt.txt", idx);
               system(temp);
               system("reboot");
            }
         }
         else
         {
            ConnectionStatus = 1;
            printf("Network Connection is OK after Reset\n");
            sprintf(temp, "echo %c > /root/reboot.txt", filename[0]-2);
            system(temp);
         }
      }
      else
      {
         filename[0] = temp[0];
         sprintf(temp, "ping -c5 %d.%d.%d.%d > /root/ping.txt", GWAddr[0], GWAddr[1], GWAddr[2], GWAddr[3]);
         //sprintf(temp, "ping -c5 %s > /root/ping.txt", ServerIP);
         system(temp);
      
         fp = fopen("/root/ping.txt", "r");
         i = 0;
         while (!feof(fp))
         {
            lines = fgets(temp, 64, fp);
            if (lines != NULL)
            {
               i++;
            }
         }
         fclose(fp);
         
         ConnectionStatus = 1;
         if(i <= 4)
         {
            ConnectionStatus = 0;
            printf("No Network Connection\n");
            printf("Please Check Network Connection with Gateway\n");

            fp = fopen("/root/rebooton.txt", "rw");
            if ( fp != NULL )
            {
               fscanf(fp, "%s", temp);
               fclose(fp);
               if(temp[0] == '1')
                  system("reboot");
            }
            else
               system("echo 0 > /root/rebooton.txt");
         }
      }
   }

   //if(ConnectionStatus == 1)
   {
      LinkStatus = 0;
      //Check_Server();
   }
   // For testing
   //ConnectionStatus = 1;
   //LinkStatus = 1;
   //TestMode = 2;

   //----------------------------------------------------------------------------------------------------------------------
   // make fifo
   if ((mknod(SERVER_FIFO, S_IFIFO | 0666, 0) < 0) && (errno != EEXIST))
   {
	   printf("CMD_FIFO create error:%d\n", errno);
	   exit(1);
   }

   if ((mknod(CLIENTA_FIFO, S_IFIFO | 0666, 0) < 0) && (errno != EEXIST))
   {
      printf("CLIENTA_FIFO create error:%d\n", errno);
      exit(1);
   }
   if ((mknod(CLIENTB_FIFO, S_IFIFO | 0666, 0) < 0) && (errno != EEXIST))
   {
      printf("CLIENTB_FIFO create error:%d\n", errno);
      exit(1);
   }
   if ((mknod(DISPLAY_FIFO, S_IFIFO | 0666, 1) < 0) && (errno != EEXIST))
   {
      printf("Display FIFO create error:%d\n", errno);
      exit(1);
   }
   if ((mknod(RS485_FIFO, S_IFIFO | 0666, 1) < 0) && (errno != EEXIST))
   {
      printf("RS485 FIFO create error:%d\n", errno);
      exit(1);
   }
   #ifdef RS485_2ND
   if ((mknod(RS485_2_FIFO, S_IFIFO | 0666, 1) < 0) && (errno != EEXIST))
   {
      printf("RS485 #2 FIFO create error:%d\n", errno);
      exit(1);
   }
   #endif
   if ((mknod(MAIN_FIFO, S_IFIFO | 0666, 1) < 0) && (errno != EEXIST))
   {
      printf("Main Processing FIFO create error:%d\n", errno);
      exit(1);
   }

   pthread_attr_init(&attr);
   pthread_attr_setstacksize(&attr, 1024*1024);

   pthread_create(&m_thread_id[0], &attr, tcp_server, NULL);
   pthread_create(&m_thread_id[1], &attr, tcp_clientA, NULL);
   pthread_create(&m_thread_id[2], &attr, tcp_clientB, NULL);
   pthread_create(&m_thread_id[3], &attr, uart1_process, NULL);
   pthread_create(&m_thread_id[4], &attr, uart2_process, NULL);
   pthread_create(&m_thread_id[5], &attr, tcp_server_client, NULL);
   pthread_create(&m_thread_id[6], &attr, uart6_process, NULL);
   #ifdef RS485_2ND
   pthread_create(&m_thread_id[7], &attr, uart4_process, NULL);
   #endif

   if((clienta_fifo_wfd = open(CLIENTA_FIFO, O_WRONLY)) < 0)
   {
      printf("Client A fifo for writing open error:%d\n", errno);
      exit(1);
   }
   if((clientb_fifo_wfd = open(CLIENTB_FIFO, O_WRONLY)) < 0)
   {
      fprintf(stderr, "Client B fifo for writing open error:%d\n", errno);
      //printf("Client B fifo for writing open error:%d\n", errno);
      exit(1);
   }
   if((display_fifo_wfd = open(DISPLAY_FIFO, O_WRONLY)) < 0)
   {
      printf("Display fifo for writing open error:%d\n", errno);
      exit(1);
   }
   if((rs485_fifo_wfd = open(RS485_FIFO, O_WRONLY)) < 0)
   {
      printf("RS485 fifo for writing open error:%d\n", errno);
      exit(1);
   }
   #ifdef RS485_2ND
   if((rs485_2_fifo_wfd = open(RS485_2_FIFO, O_WRONLY)) < 0)
   {
      printf("RS485 fifo for writing open error:%d\n", errno);
      exit(1);
   }
   #endif
   if ((main_rfd = open(MAIN_FIFO, O_RDONLY)) < 0)
   {
      printf("main processing recive fifo for write open error:%d\n", errno);
      exit(1);
   }
  
   printf("FIFO Making Done\n");   

   if(LCDType == 0)
      Init_spi();

	system("echo 36 > /sys/class/gpio/export");
	system("echo in > /sys/class/gpio/gpio36/direction");

   LED_Flag = 1;
   system("echo 37 > /sys/class/gpio/export");
   system("echo out > /sys/class/gpio/gpio37/direction");
   system("echo 1 > /sys/class/gpio/gpio37/value");

	system("echo 173 > /sys/class/gpio/export");
	system("echo out > /sys/class/gpio/gpio173/direction");
	system("echo 1 > /sys/class/gpio/gpio173/value");
   //BTNfp = fopen("/sys/class/gpio/gpio36/value", "rb");

   createTimer(&basic_timerID, 0, 500, basic_timer);

   system("ntpq -p > /setup/ntp.txt");
	fp = fopen("/setup/ntp.txt", "r");
   i = 0;
   while (!feof(fp))
   {
      lines = fgets(temp, 64, fp);
      if (lines != NULL)
      {
         i++;
      }
   }
   fclose(fp);

   if(i <= 2)
   {
		printf("No NTP Time Synchronization. Wait...\n");
      sleep(5);
      system("ntpq -p > /setup/ntp.txt");
      fp = fopen("/setup/ntp.txt", "r");
      i = 0;
      while (!feof(fp))
      {
         lines = fgets(temp, 64, fp);
         if (lines != NULL)
         {
            i++;
         }
      }
      fclose(fp);
      
      if(i <= 2)
      {
         cmd_a.event = 5;
         if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
            printf("Writing data to client_a_fifo is failed!:%d\n", errno);
      }
   }

   //----------------------------------------------------------------------------------------------------------------------
   memset(&cmd_a, 0xFF, sizeof(client_cmd_t));
   memset(&cmd_b, 0xFF, sizeof(clientB_cmd_t));

   for(i = 0;  i < MAX_SS;  i++)
      memset(&pre_cmd_a[i], 0xFF, sizeof(client_cmd_t));

   #if 0
   FD_ZERO(&readfds);
   FD_SET(main_rfd, &readfds);
   #endif
   while(1)
   {
      int      ptr_5sec;   // 0 ~ 59
      int      ptr_5min;   // 0 ~ 5
      int      data5ptr;   // 0 ~ 287
      int      data30ptr;  // 0 ~ 47
      int      ptr_mon, ptr_day;
      int      tt_hour, tt_min;
      char     datetime[9];
   
      int      flag_tnoh_needed;
   
      char recv_cmd;
      int  res;
      #if 0
      temps = readfds;
      if (select((main_rfd + 1), &temps, NULL, NULL, (struct timeval *)NULL) < 0)
      {
         //fprintf(stderr, "select error when data is received from main:%d\n", errno);
         continue;
      }

      if (FD_ISSET(main_rfd, &temps) == 0)
         continue;
      #endif
      res = read(main_rfd, &recv_cmd, 1);

      if(res < 0 || recv_cmd != 0x77)
         continue;

      if(TxTTIM > 0)    TxTTIM--;

      ticks1 = time(NULL) + TIMEGAP;        // (KST)
      //printf("working Main\n");

      // Data_Processing
      lt_data = localtime(&ticks1);
      cur_time.tm_year = lt_data->tm_year;
      cur_time.tm_mon  = lt_data->tm_mon;
      cur_time.tm_mday = lt_data->tm_mday;
      cur_time.tm_hour = lt_data->tm_hour;
      cur_time.tm_min  = lt_data->tm_min;
      cur_time.tm_sec  = lt_data->tm_sec;

      if((cur_time.tm_sec % 5) == 0)
      {  // 5초자료 생성 및 일일마감자료 생성 요청
         pre_make_data();
         ptr_5sec = (ticks1 % 300) / 5;
         make_5sec_data(ptr_5sec);

         if(ADCCal == 1)
         {
            fp = fopen("/setup/adcoffset.txt", "w");
            if ( fp != NULL )
            {
              sprintf(temp, "0,0,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", ADCCalVal[2], ADCCalVal[3],
              ADCCalVal[ 4], ADCCalVal[ 5], ADCCalVal[ 6], ADCCalVal[ 7], ADCCalVal[ 8], ADCCalVal[ 9], 
              ADCCalVal[10], ADCCalVal[11], ADCCalVal[12], ADCCalVal[13], ADCCalVal[14], ADCCalVal[15]);
              printf("ADC Cal=%s", temp);
              fputs(temp, fp);
              fclose(fp);
            }
         }

         if( DayFlag == 1 || DayCount > 0 )
         {  // 일일마감자료 생성 요청
            printf("MAIN3:Daily Processing by Changing Date\n");
            for(idx = 0;  idx < MAX_SS;  idx++)
            {
               if(strcmp(tempSmoke[idx], "null") == 0)
                  continue;
         
               DayFlag = 0;
               cmd_a.sscode = idx;
               cmd_a.event = 3;
               cmd_a.mon  = DayMonth[DayRead];
               cmd_a.day  = DayDate[DayRead];
               if(++DayRead >= 3) DayRead = 0;
               if(DayCount > 0 )  DayCount--;
               printf("MAIN4:Daily Processing:%d/%d\n", cmd_a.mon, cmd_a.day);
         
               if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_a_fifo is failed!:%d\n", errno);
            }
         }
         
         if (cur_time.tm_sec == 0)
         {
            //----------------------------------------------------------------------------------------------
            if ( cur_time.tm_hour == 0 && cur_time.tm_min == 0)
            {  // 일일마감자료 생성 요청
               daily_process(ticks1);

               if((cur_time.tm_mday%10) == 0)
               {
                  system("cp /root/log.txt /root/logp.txt");
                  system("rm /root/log.txt");
               }

               printf("MAIN1:Daily Processing:%d/%d\n", cur_time.tm_mon+1, cur_time.tm_mday);

               for(idx = 0;  idx < MAX_SS;  idx++)
               {
                  if(strcmp(tempSmoke[idx], "null") == 0)
                     continue;

                  ticks3 = ticks1 - 24 * 3600;
                  lt_end = localtime(&ticks3);

                  cmd_a.sscode = idx;
                  cmd_a.event = 3;
                  cmd_a.mon  = lt_end->tm_mon + 1;
                  cmd_a.day  = lt_end->tm_mday;
                  printf("MAIN2:Daily Processing:%d/%d\n", cmd_a.mon, cmd_a.day);

                  if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
                     printf("Writing data to client_a_fifo is failed!:%d\n", errno);
               }

               #if 1
               if ( cur_time.tm_mon != data_tm_mon_save )
               {
                  data_tm_mon_save = cur_time.tm_mon;
                  clean_process();
               }
               if ( cur_time.tm_mday != data_tm_day_save )
               {
                  data_tm_day_save = cur_time.tm_mday;
                  clean_process2(ticks1);
               }
               #endif
            }

            for(idx = 0;  idx < MAX_SS;  idx++)
            {
               if ( TransTime[idx] != 9999 )
               {
                  tt_hour = (TransTime[idx] / 100);
                  tt_min = TransTime[idx] - (tt_hour * 100);
                  if ( cur_time.tm_hour == tt_hour && cur_time.tm_min == tt_min)
                  {  // 미전송자료 전송시간 알림
                     printf("\nDATA:미전송자료 전송시간 알림!\n");
                     flag_data_to_clientB[idx] = 1;
                  }
               }
            }

            if ( cur_time.tm_hour == (atoi(tempCom)%24) && cur_time.tm_min == 0 && TxTTIM == 0)
            {
               printf("\nDATA:서버시간 조회요청 알림!\n");

               TxTTIM = 60;
               cmd_a.event = 5;
               if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_a_fifo is failed!:%d\n", errno);
            }
         }
      }

      if(cur_time.tm_sec == 56)
      {  // ptr_5min setting, 자료생성 및 "/alive/datetime.txt" 기록
         if(LinkStatus == 0 && (cur_time.tm_min % 5) != 4)
         {
            Check_Server();
         }

         if(LCDOnTimer > 0)
         {
            LCDOnTimer--;
            if(LCDOnTimer == 0)  LCDOnFlag = 0;
         }

         if((cur_time.tm_min % 5) == 4)
         {
            if(GW_Type >= 0x80)
               Make_Real_DataN(ticks1);
            else
               Make_Real_Data(ticks1);
         }
      //}

      //if(cur_time.tm_sec == 58)
      //{  // CLIENTA에 통보
         if((cur_time.tm_min % 5) == 4)
         {  // 5분 자료 전송, 30분 자료 전송(00분, 30분)
            for(i = 0;  i < MAX_SS;  i++)
            {
               if(strcmp(tempSmoke[i], "null") == 0)
                  continue;

               #if 1
               pre_cmd_a[i].mon     = cur_time.tm_mon + 1 - 1;
               pre_cmd_a[i].day     = cur_time.tm_mday - 1;
               pre_cmd_a[i].ptr5    = Calc_0_287(cur_time.tm_hour, cur_time.tm_min - 4);
               pre_cmd_a[i].sscode  = i;

               if(((cur_time.tm_min%30) / 5) == 5)
               {
                  pre_cmd_a[i].ptr30 = Calc_0_47(cur_time.tm_hour, cur_time.tm_min - 29);
                  pre_cmd_a[i].event = 2;
               }
               else
               {
                  pre_cmd_a[i].ptr30 = 0xFF;
                  pre_cmd_a[i].event = 1;
               }

               #else

               cmd_a.mon  = cur_time.tm_mon + 1 - 1;
               cmd_a.day  = cur_time.tm_mday - 1;
               cmd_a.ptr5 = Calc_0_287(cur_time.tm_hour, cur_time.tm_min - 4);
               cmd_a.sscode = i;
      
               if(((cur_time.tm_min%30) / 5) == 5)
               {
                  cmd_a.ptr30 = Calc_0_47(cur_time.tm_hour, cur_time.tm_min - 29);
                  cmd_a.event = 2;
               }
               else
                  cmd_a.event = 1;

               if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_a_fifo is failed!:%d\n", errno);
               #endif
            }
         }
      }

      if(TimeCFlag > 0)
      {  // CLIENTA에 통보
         {  // 5분 자료 전송, 30분 자료 전송(00분, 30분)
            for(idx = 0;  idx < MAX_SS;  idx++)
            {
               if(strcmp(tempSmoke[idx], "null") == 0)
                  continue;

               cmd_a.mon  = TimeCStruct.tm_mon + 1 - 1;
               cmd_a.day  = TimeCStruct.tm_mday - 1;
               cmd_a.ptr5 = Calc_0_287(TimeCStruct.tm_hour, TimeCStruct.tm_min - 4);
               cmd_a.ptr30 = Calc_0_47(TimeCStruct.tm_hour, TimeCStruct.tm_min - 29);
               cmd_a.sscode = idx;

               if(TimeCFlag & 0x02)
               {
                  cmd_a.event = 2;
                  if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
                     printf("Writing data to client_a_fifo is failed!:%d\n", errno);
               }

               if(TimeCFlag & 0x01)
               {
                  cmd_a.event = 1;
                  if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
                     printf("Writing data to client_a_fifo is failed!:%d\n", errno);
               }
            }
         }
         TimeCFlag = 0;
      }

      //*************************************************************************************************
      #if 1
      if((cur_time.tm_min%5) == 0 && cur_time.tm_sec == 30)
      {  // 5분 자료 전송, 30분 자료 전송(00분, 30분)
         for(i = 0;  i < MAX_SS;  i++)
         {
            if(strcmp(tempSmoke[i], "null") == 0)
               continue;

            if(pre_cmd_a[i].event < 0xFF)
            {
               memcpy(&cmd_a, &pre_cmd_a[i], sizeof(client_cmd_t));
               memset(&pre_cmd_a[i], 0xFF, sizeof(client_cmd_t));

               if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_a_fifo is failed!:%d\n", errno);
            }
         }
      }

      if((cur_time.tm_min%5) == 4 && cur_time.tm_sec == 00)
      {  // 5분 자료 전송, 30분 자료 전송(00분, 30분)
         for(i = 0;  i < MAX_SS;  i++)
         {
            if(TransFlag[i] < 2)
            {
               memset(&pre_cmd_a[i], 0xFF, sizeof(client_cmd_t));
            }
            else if(pre_cmd_a[i].event < 0xFF)
            {
               memcpy(&cmd_a, &pre_cmd_a[i], sizeof(client_cmd_t));
               memset(&pre_cmd_a[i], 0xFF, sizeof(client_cmd_t));

               if (write(clienta_fifo_wfd, (char *)&cmd_a, sizeof(client_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_a_fifo is failed!:%d\n", errno);
            }
         }
      }
      #endif

      if((cur_time.tm_min%5) == 1 && cur_time.tm_sec == 20)
      {  // 일일마감자료 존재여부 확인 시작(TDDH)
         //printf("Check TDDH.\n");
         for(i = 0;  i < MAX_SS;  i++)
         {
            if(strcmp(tempSmoke[i], "null") == 0)
               continue;

            ticks2 = goback30days(ticks1);
            data5ptr = 0;
            lt_start = localtime(&ticks2);
            while (1)
            {
               sprintf(filename, "%s/dailyF/%02d/%02d/dailyF.txt", DataPath[i], lt_start->tm_mon + 1, lt_start->tm_mday);
               if(CheckB_Data_File(filename) == 1)
               {
                  data5ptr = 1;
                  break;
               }

               ticks2 += (24 * 60 * 60); // 24시간 추가
               lt_start = localtime(&ticks2);
               if ( ticks2 > ticks1 )
                  break;
            }

            cmd_b.tick = ticks1;
            cmd_b.flag = 0;
            cmd_b.sscode = i;
            if(data5ptr == 1 && (transmode[i] == 1 || transmode[i] == 2))
            {
               cmd_b.event = 1;
               if (write(clientb_fifo_wfd, (char *)&cmd_b, sizeof(clientB_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_b_fifo is failed!:%d\n", errno);
            }
         }         


         for(i = 0;  i < MAX_SS;  i++)
         {
            if(strcmp(tempSmoke[i], "null") == 0)
               continue;

            ticks2 = goback30days(ticks1);
            data30ptr = 0;
            lt_start = localtime(&ticks2);
            while (1)
            {
               sprintf(filename, "%s/dailyH/%02d/%02d/dailyH.txt", DataPath[i], lt_start->tm_mon + 1, lt_start->tm_mday);
               if(CheckB_Data_File(filename) == 1)
               {
                  data30ptr = 1;
                  break;
               }
         
               ticks2 += (24 * 60 * 60); // 24시간 추가
               lt_start = localtime(&ticks2);
               if ( ticks2 > ticks1 )
                  break;
            }

            cmd_b.tick = ticks1;
            cmd_b.flag = 0;
            cmd_b.sscode = i;
            if(data30ptr == 1 && (transmode[i] == 0 || transmode[i] == 1))
            {
               //printf("Send TDDH[%d/%d].\n", lt_start->tm_mon + 1, lt_start->tm_mday);
               cmd_b.event = 2;
               if (write(clientb_fifo_wfd, (char *)&cmd_b, sizeof(clientB_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_b_fifo is failed!:%d\n", errno);
            }
         }
      }
      // 일일마감자료 존재여부 확인 완료(TDDH)

      if((cur_time.tm_min%5) == 2 && cur_time.tm_sec == 20)
      {  // 전원단절구간전송 존재여부 확인 시작(TOFH)
         for(i = 0;  i < MAX_SS;  i++)
         {
            if(strcmp(tempSmoke[i], "null") == 0)
               continue;

            ticks2 = goback72hours(ticks1);
            data5ptr = 0;
            lt_start = localtime(&ticks2);
            while (1)
            {
               sprintf(filename, "%s/tofhF/%02d/%02d/tofhF.txt", DataPath[i], lt_start->tm_mon + 1, lt_start->tm_mday);
               if(CheckB_Data_File(filename) == 1)
               {
                  data5ptr = 1;
                  break;
               }

               ticks2 += (24 * 60 * 60); // 24시간 추가
               lt_start = localtime(&ticks2);
               if ( ticks2 > ticks1 )
                  break;
            }

            cmd_b.tick = ticks1;
            cmd_b.flag = 0;
            cmd_b.sscode = i;
            if(data5ptr == 1 && (transmode[i] == 1 || transmode[i] == 2))
            {
               cmd_b.event = 3;
               if (write(clientb_fifo_wfd, (char *)&cmd_b, sizeof(clientB_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_b_fifo is failed!:%d\n", errno);
            }
         }

         for(i = 0;  i < MAX_SS;  i++)
         {
            if(strcmp(tempSmoke[i], "null") == 0)
               continue;

            ticks2 = goback72hours(ticks1);
            data30ptr = 0;
            lt_start = localtime(&ticks2);
            while (1)
            {
               sprintf(filename, "%s/tofhH/%02d/%02d/tofhH.txt", DataPath[i], lt_start->tm_mon + 1, lt_start->tm_mday);
               if(CheckB_Data_File(filename) == 1)
               {
                  data30ptr = 1;
                  break;
               }

               ticks2 += (24 * 60 * 60); // 24시간 추가
               lt_start = localtime(&ticks2);
               if ( ticks2 > ticks1 )
                  break;
            }

            cmd_b.tick = ticks1;
            cmd_b.flag = 0;
            cmd_b.sscode = i;
            if(data30ptr == 1 && (transmode[i] == 0 || transmode[i] == 1))
            {
               cmd_b.event = 4;
               if (write(clientb_fifo_wfd, (char *)&cmd_b, sizeof(clientB_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_b_fifo is failed!:%d\n", errno);
            }
         }
      }
      // 전원단절구간전송 존재여부 확인 완료(TOFH)

      for(idx = 0;  idx < MAX_SS;  idx++)
      {
         if(strcmp(tempSmoke[idx], "null") == 0)
            continue;
      
         if(((cur_time.tm_min%5) == 3 && cur_time.tm_sec == 20 && TransTime[idx] == 9999 && TransFlag[idx] == 0) || 
            TransOKFlag[idx] == 1 || flag_data_to_clientB[idx])
         {  // 미전송자료 존재여부 확인 시작(TFDH)
            //int   idx;

            flag_data_to_clientB[idx] = 0;
            TransOKFlag[idx] = 0; 

            ticks2 = goback72hours(ticks1);
            data5ptr = 0;
            lt_start = localtime(&ticks2);
            while (1)
            {
               i = lt_start->tm_mon + 1 - 1;
               j = lt_start->tm_mday - 1;
               ch = Calc_0_287(lt_start->tm_hour, lt_start->tm_min);
               sprintf(filename, "%s/saveF/%02d/%02d/%03d.txt", DataPath[idx], i + 1, j + 1, ch);
               //printf("CLIENTB:filename = %s\n", filename);
               fp = fopen(filename, "r");
               if ( fp != NULL )
               {
                  if (fgets(temp, 64, fp) != NULL)
                  {
                     //printf("CLIENTB:1'st line of %s = %s", filename, temp);
                     // '0','A':생성, '1','B':ACK수신, '2','C':NAK수신, '3','D':응답없음, '4','E':서버와연결끊어짐, 'F','A':기타
                     if (/* temp[0] == '2' ||*/ temp[0] == '3' || temp[0] == '4' || temp[0] == '5')
                     {  // 자동전송 대상 찾았음
                        data5ptr = 1;
                        fclose(fp);
                        break;
                     }
                     else
                        fclose(fp);
                  }
                  else
                     fclose(fp);
               }

               ticks2 += 300;   // 5분 추가
               lt_start = localtime(&ticks2);
               if ( ticks2 > ticks1 )
                  break;
            }

            cmd_b.tick = ticks1;
            cmd_b.flag = 0;
            cmd_b.sscode = idx;
            if(data5ptr == 1 && (transmode[idx] == 1 || transmode[idx] == 2))
            {
               cmd_b.event = 7;
               if (write(clientb_fifo_wfd, (char *)&cmd_b, sizeof(clientB_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_b_fifo is failed!:%d\n", errno);
            }

            ticks2 = goback72hours(ticks1);
            data30ptr = 0;
            lt_start = localtime(&ticks2);
            while (1)
            {
               if( lt_start->tm_min == 0 || lt_start->tm_min == 30 )
               {
                  i = lt_start->tm_mon + 1 - 1;
                  j = lt_start->tm_mday - 1;
                  ch = Calc_0_47(lt_start->tm_hour, lt_start->tm_min);
                  sprintf(filename, "%s/saveH/%02d/%02d/%03d.txt", DataPath[idx], i + 1, j + 1, ch);
                  //printf("CLIENTB:filename = %s\n", filename);
                  fp = fopen(filename, "r");
                  if ( fp != NULL )
                  {
                     if (fgets(temp, 64, fp) != NULL)
                     {
                        //printf("CLIENTB:1'st line of %s = %s", filename, temp);
                        // '0','A':생성, '1','B':ACK수신, '2','C':NAK수신, '3','D':응답없음, '4','E':서버와연결끊어짐, 'F','A':기타
                        if ( /*temp[0] == '2' ||*/ temp[0] == '3' || temp[0] == '4' || temp[0] == '5')
                        {  // 자동전송 대상 찾았음
                           data30ptr = 1;
                           fclose(fp);
                           break;
                        }
                        else
                           fclose(fp);
                     }
                     else
                        fclose(fp);
                  }
               }

               ticks2 += 300;   // 5분 추가
               lt_start = localtime(&ticks2);
               if ( ticks2 > ticks1 )
                  break;
            }

            cmd_b.tick = ticks1;
            cmd_b.flag = 0;
            cmd_b.sscode = idx;
            if(data30ptr == 1 && (transmode[idx] == 0 || transmode[idx] == 1))
            //if(transmode[idx] == 0)
            {
               if(transmode[idx] == 0)    cmd_b.event = 5;
               else                       cmd_b.event = 6;
               if (write(clientb_fifo_wfd, (char *)&cmd_b, sizeof(clientB_cmd_t)) < 0) // to wait time event
                  printf("Writing data to client_b_fifo is failed!:%d\n", errno);
            }
         }
         // 미전송자료 존재여부 확인 종료(TFDH)
      }
   }
   
   //----------------------------------------------------------------------------------------------------------------------
   //----------------------------------------------------------------------------------------------------------------------
   pthread_join(m_thread_id[0], (void**)&sts);
   pthread_join(m_thread_id[1], (void**)&sts);
   pthread_join(m_thread_id[2], (void**)&sts);
   pthread_join(m_thread_id[3], (void**)&sts);
   pthread_join(m_thread_id[4], (void**)&sts);
   pthread_join(m_thread_id[5], (void**)&sts);
   pthread_join(m_thread_id[6], (void**)&sts);
   #ifdef RS485_2ND
   pthread_join(m_thread_id[7], (void**)&sts);
   #endif
   //----------------------------------------------------------------------------------------------------------------------
   sts = pthread_mutex_destroy(&mutex);

   return 0;
   //----------------------------------------------------------------------------------------------------------------------
}

