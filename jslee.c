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

uint32_t Timer1_Flag = 0;
uint32_t Timer1Sec = 0;

//uint16_t ADC_Ch;
uint8_t  ADC_Index = 0;
uint16_t RealADC_Value[MAX_ADC_CH][MAX_ADC_COUNT];
int      ADC_Value[MAX_CH];

uint8_t  LoginFlag = 0;
uint8_t  LoginOKFlag = 0;

uint8_t  ComType = 0xFF;
uint8_t  PwdFlag = 0;
uint8_t  TypeID = 0;
uint8_t  SubBDID = 0;
int      ChInfo = 0xFFFF;

ParseValue  RxParseVal;

#if 1  // RX Data Parsing Test
char     TestBuf[BUFSIZE] = "{\"cmd\":\"r\",\"type\":\"esp_gw\"}";
#endif

char     RecvBuf[BUFSIZE];
int      RxFlag1;
int      RxState1;
int      RxBuff1Cnt;
char     RxBuff1[BUFSIZE];
int      TxBuff1Cnt;
char     TxBuff1[BUFSIZE];

int      TxBuff2Cnt;
char     TxBuff2[512];

int      RxFlag4;
int      RxState4;
int      TxBuff4Cnt;
char     TxBuff4[100];

int      RxFlag6;
int      RxState6;
int      TxBuff6Cnt;
char     TxBuff6[100];

ParseMsg RxParseBuff;
ParseMsg TxParseBuff;

int      LCDIndex = 0;
int      LCDFlag = 0;
int      CurTemp = 0xFFFF;
int      CurPress = 0xFFFF;
int      CurpH = 0xFFFF;
int      CurCur1 = 0xFFFF;
int      CurCur2 = 0xFFFF;
int      CurCur3 = 0xFFFF;
int      CurCur4 = 0xFFFF;
int      CurCIdx = 0;

uint8_t  TestMode = 0;

int      BlankCnt = 0;

//-----------------------------------------------------------------------------------------
// Set by ESP-32
ChimneyData ChimData[MAX_SS];

REPORTData  Rep5Sec[60];			// 보고자료(5초)
REPORTData  Rep5Min[6];				// 보고자료(5분)
REPORTData  Rep30Min;				// 보고자료(30분)

TRANSData   E5Min[MAX_SS][6];    // 배출장치 교대 운전 5분 자료
TRANSData   F5Min[MAX_SS][6];    // 송풍장치 교대 운전 5분 자료
TRANSData   P5Min[MAX_SS][6];    // 방지장치 교대 운전 5분 자료
TRANSData   E30Min[MAX_SS];      // 배출장치 교대 운전 30분 자료
TRANSData   F30Min[MAX_SS];      // 송풍장치 교대 운전 30분 자료
TRANSData   P30Min[MAX_SS];      // 방지장치 교대 운전 30분 자료

// 배출장치 교대 운전 자료
ADC_Info    EInfo[MAX_SS];
// 송풍장치 교대 운전 자료
ADC_Info    FInfo[MAX_SS];
// 방지장치 교대 운전 자료
ADC_Info    PInfo[MAX_SS];

uint8_t     Rep5SecCntr = 0;
uint8_t     Rep5MinCntr = 0;

ADC_Info AdcInfo[MAX_CH];

// 배출장치 교대 운전 자료
ADC_InfoN   EInfoInt[MAX_SS];
// 송풍장치 교대 운전 자료
ADC_InfoN   FInfoInt[MAX_SS];
// 방지장치 교대 운전 자료
ADC_InfoN   PInfoInt[MAX_SS];

ADC_InfoN   AdcInfoInt[MAX_CH];

// JONATHAN_20231028
CHANNELInfo CHInfo[MAX_CH];      // ADC채널정보 초기화

uint8_t  ValidADC[MAX_CH];
// 방지시설 상태
uint8_t  BSStatus[MAX_CH];
// 현재시설 상태
uint8_t  SStatus[MAX_CH];
// 시설가동 상태
uint8_t  OPStatus[MAX_CH];

int      ADCOffset[MAX_ADC_CH]   = { 0, 0, 1, 0, 0, 0, 1, 1, 1, 2, 0, 1, 1, 2, 2, 2 };
int      ADCCalVal[MAX_ADC_CH]   = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

uint8_t  SensorStatus[MAX_CH];

char     ADCCal                  = 0;

char     LoginID [MAXPARSEMSG]   = { "\"admin\"" };
char     LoginPWD[MAXPARSEMSG]   = { "\"12345678\"" };
char     GWCode  [MAXPARSEMSG]   = { "\"DT \""};
char     GWVer   [MAXPARSEMSG]   = { "\"1.00\""};

char     TxTime[5]               = { "9999" };
char     PassWD[11]              = { "1111111111" };

uint8_t  CheckPwd                = 0;

FTPData  FtpInfo;

char     MfgCode[3]              = { "CC" };
char     GWModel[21]             = { "CCIOT-S" };
char     FWVersion[21]           = { "CCIOT-S-LUX-05:41" };
char     GWModelM[21]            = { "CCIOT-D" };
char     FWVersionM[21]          = { "CCIOT-D-LUX-D5:26" };
char     GWModelT[21]            = { "CCIOT-A" };
char     FWVersionT[21]          = { "CCIOT-A-LUX-06:11" };
char     FWVerSW[]               = { "\nOTA1539S:41\n" };
char     FWVerSWM[]              = { "\nOTA1539D:26\n" };
char     FWVerSWT[]              = { "\nOTA1539T:11\n" };
//UINT     HashCode[8]             = { 0, 0, 0, 0, 0, 0, 0, 0 };
char     HashCode[32]             = {0};
   
uint8_t  DHCPFlag                = 1;
uint8_t  GWAddr[4]               = { 192, 168, 11, 1 };
uint8_t  IPAddr[4]               = { 192, 168, 11, 6 };
uint8_t  NetMask[4]              = { 255, 255, 255, 0 };
char     ServerIP[MAXPARSEMSG]   = { "\"10.101.151.200\""};
uint16_t ServerPort              = 5010;

// added by l.w.i -------------------------------------------------
pid_t		pid;
uint8_t  transmode[MAX_SS];
uint16_t TransTime[MAX_SS];
uint8_t  TransFlag[MAX_SS];
uint8_t  TransOKFlag[MAX_SS];
uint8_t  TimeCFlag                     = 0;
struct tm   TimeCStruct                = {0};
time_t   Ticks_Cur                     = {0};
time_t   Ticks_New                     = {0};
uint8_t  TickCFlag                     = 0;
uint8_t  DayFlag                       = 0;
uint8_t  DayWrite                      = 0;
uint8_t  DayRead                       = 0;
uint8_t  DayCount                      = 0;
uint8_t  DayMonth[3]                   = { 0xFF, 0xFF, 0xFF };
uint8_t  DayDate[3]                    = { 0xFF, 0xFF, 0xFF };

uint16_t startcnt[MAX_SS];       // StartDely / 5
uint16_t stopcnt [MAX_SS];       // StopDely / 5
uint16_t LocalPort                     = 5010;
uint16_t StartDely[MAX_SS];   // 배출가동유예시간 (5분단위)
uint16_t StopDely [MAX_SS];   // 방지중지유예시간	(5분단위)
uint16_t Eoffon[MAX_CH];								// 배출시설 가동시작 시점
uint16_t Ponoff[MAX_CH];								// 방지시설 가동중지 시점
uint8_t ErunPrvs[MAX_CH];								// 배출시설 이전가동상태
uint8_t ErunCurr[MAX_CH];								// 배출시설 현재가동상태
uint8_t PrunPrvs[MAX_CH];								// 방지시설 이전가동상태
uint8_t PrunCurr[MAX_CH];								// 방지시설 현재가동상태

uint16_t TEoffon[MAX_SS];                       // 배출시설 가동시작 시점
uint16_t TFoffon[MAX_SS];
uint16_t TPoffon[MAX_SS];
uint16_t TEonoff[MAX_SS];                       // 방지시설 가동중지 시점
uint16_t TFonoff[MAX_SS];
uint16_t TPonoff[MAX_SS];
uint8_t TEErunPrvs[MAX_SS];                     // 배출시설 이전가동상태
uint8_t TFErunPrvs[MAX_SS];
uint8_t TPErunPrvs[MAX_SS];
uint8_t TEErunCurr[MAX_SS];                     // 배출시설 현재가동상태
uint8_t TFErunCurr[MAX_SS];
uint8_t TPErunCurr[MAX_SS];
uint8_t TEPrunPrvs[MAX_SS];                     // 방지시설 이전가동상태
uint8_t TFPrunPrvs[MAX_SS];
uint8_t TPPrunPrvs[MAX_SS];
uint8_t TEPrunCurr[MAX_SS];                     // 방지시설 현재가동상태
uint8_t TFPrunCurr[MAX_SS];
uint8_t TPPrunCurr[MAX_SS];
// ----------------------------------------------------------------
uint8_t  GW_Type = 0x81;

char     ComCode           [MAXPARSEMSG]  = { "\"1234567\"" };
char     SmokeStack[MAX_SS][MAXPARSEMSG];

char     DataPath  [MAX_SS][15] = { "", "/gateway1", "/gateway2", "/gateway3", "/gateway4", "/gateway5", "/gateway6", "/gateway7",
                                    "/gateway8", "/gateway9", "/gateway10", "/gateway11", "/gateway12", "/gateway13", "/gateway14", "/gateway15" };

uint8_t  UartType[10]            = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

uint8_t  YearDateTime[7]         = { 20, 23, 10, 05, 10, 10, 0 };

uint8_t  ConnectionStatus = 1;
uint8_t  LinkStatus       = 0;
uint8_t  LCDOnFlag        = 1;
uint8_t  LCDOnTimer       = 30;
uint8_t  LCDOnCntr        = 0;
uint8_t  LCDType          = 0;
uint8_t  LED_Flag         = 1;

int      FirstCH[MAX_SS]  = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
int      LastCH [MAX_SS]  = { MAX_CH, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

//-----------------------------------------------------------------------------------------

const char HeaderString[MAX_ID][MAXPARSEMSG] = {
   { "\"status\""    },
   { "\"datetime\""  },
   { "\"value0\""    },
   { "\"value1\""    },
   { "\"value2\""    },
   { "\"value3\""    },
   { "\"value4\""    },
   { "\"value5\""    },
   { "\"value6\""    },
   { "\"value7\""    },
   { "\"value8\""    },
   { "\"value9\""    },
   { "\"value10\""   },
   { "\"value11\""   },
   { "\"value12\""   },
   { "\"value13\""   },
   { "\"value14\""   },
   { "\"value15\""   },

   { "\"adc1\""      },
   { "\"adc2\""      },
   { "\"adc3\""      },
   { "\"adc4\""      },
   { "\"adc5\""      },
   { "\"adc6\""      },
   { "\"adc7\""      },
   { "\"adc8\""      },
   { "\"adc9\""      },
   { "\"adc10\""     },
   { "\"adc11\""     },
   { "\"adc12\""     },
   { "\"adc13\""     },
   { "\"adc14\""     },
   { "\"adc15\""     },
   { "\"adc16\""     },

   { "\"type1\""     },
   { "\"type2\""     },
   { "\"type3\""     },
   { "\"type4\""     },
   { "\"type5\""     },
   { "\"type6\""     },
   { "\"type7\""     },
   { "\"type8\""     },
   { "\"type9\""     },
   { "\"type10\""    },
   { "\"type11\""    },
   { "\"type12\""    },
   { "\"type13\""    },
   { "\"type14\""    },
   { "\"type15\""    },
   { "\"type16\""    },

   { "\"login_id\""  },
   { "\"login_pwd\"" },
   { "\"pw\""        },

   { "\"gw_code\""   },
   { "\"gw_ver\""    },

   { "\"dhcp\""      },
   { "\"gateway\""   },
   { "\"ipaddr\""    },
   { "\"netmask\""   },

   { "\"svr_ip\""    },
   { "\"svr_port\""  },

   { "\"comp_code\""  },
   { "\"smokestack\"" },

   { "\"uart1\""     },
   { "\"uart2\""     },
   { "\"uart3\""     },
   { "\"uart4\""     },
   { "\"uart5\""     },
   { "\"uart6\""     },
   { "\"uart7\""     },
   { "\"uart8\""     },
   { "\"uart9\""     },
   { "\"uart10\""    },

   { "\"century\""   },
   { "\"year\""      },
   { "\"month\""     },
   { "\"date\""      },
   { "\"hour\""      },
   { "\"minute\""    },
   { "\"second\""    },

   { "\"cmd\""       },
   { "\"type\""      },

   { "\"a_ch\""      },
   { "\"a_type\""    },
   { "\"a_sts\""     },
   { "\"a_min\""     },
   { "\"a_ref\""     },
   { "\"a_max\""     },
   { "\"a_faci\""    },
   { "\"a_opt\""     },

   { "\"rela\""      },
   { "\"a_faciN\""   },
   { "\"s_bd\""      },
   { "\"mac\""       },
   { "\"cc0\""       },
   { "\"ss0\""       },
   { "\"ss1\""       },
   { "\"ss2\""       },
   { "\"ss3\""       },
   { "\"ss4\""       },
   { "\"ss5\""       },
   { "\"ss6\""       },
   { "\"ss7\""       },

   { "\"ssu1\""      },
   { "\"ssu2\""      },
   { "\"ssu3\""      },
   { "\"ssu4\""      },
   { "\"ssu5\""      },
   { "\"ssu6\""      },
   { "\"ssu7\""      },
   { "\"ssu8\""      },

   { "\"ssc1\""      },
   { "\"ssc2\""      },
   { "\"ssc3\""      },
   { "\"ssc4\""      },
   { "\"ssc5\""      },
   { "\"ssc6\""      },
   { "\"ssc7\""      },
   { "\"ssc8\""      },

   { "\"gw_type\""   },
};

const char ADCTypeString[MAX_ADC_TYPE][MAXPARSEMSG] = {
   { "\"null\""      },
   { "\"pt-100\""    },
   { "\"ph\""        },
   { "\"current\""   },
   { "\"pressure\""  },
   { "\"check\""     },
};

const char ESPReqString[MAX_ESP_REQ][MAXPARSEMSG] = {
   { "\"esp_null\""  },
   { "\"esp_gw\""    },
   { "\"esp_nw\""    },
   { "\"esp_svr\""   },
   { "\"esp_comp\""  },
   { "\"esp_dt\""    },
   { "\"a_val\""     },
   { "\"esp_uart\""  },
   { "\"a_type\""    },
   { "\"a_faci\""    },
   { "\"a_sts\""     },
   { "\"a_chim\""    },
   { "\"adc0\""      },
   { "\"adc1\""      },
   { "\"adc2\""      },
   { "\"adc3\""      },
   { "\"adc4\""      },
   { "\"adc5\""      },
   { "\"adc6\""      },
   { "\"adc7\""      },
   { "\"adc8\""      },
   { "\"adc9\""      },
   { "\"adc10\""     },
   { "\"adc11\""     },
   { "\"adc12\""     },
   { "\"adc13\""     },
   { "\"adc14\""     },
   { "\"adc15\""     },

   { "\"esp_rela\""  },
};

const char UARTTypeString[MAX_UART_TYPE][MAXPARSEMSG] = {
   { "\"null\""       },
   { "\"lora_rcv\""   },
   { "\"lora_poll\""  },
   { "\"watt_meter\"" },
};

const uint16_t CmdbyCH[16] = { 0x1000, 0x1080, 0x1100, 0x1180, 0x1200, 0x1280, 0x1300, 0x1380, 0x1400, 0x1480, 0x1500, 0x1580, 0x1600, 0x1680, 0x1700, 0x1780 };


