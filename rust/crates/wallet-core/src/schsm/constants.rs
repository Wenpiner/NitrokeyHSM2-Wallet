/// SmartCard-HSM AID: E8 2B 06 01 04 01 81 C3 1F 02 01
pub const SCHSM_AID: [u8; 11] = [
    0xE8, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xC3, 0x1F, 0x02, 0x01,
];

/// EF.C_DevAut (Device & DICA CVC 证书链)
pub const FID_EF_DEV_AUT: u16 = 0x2F02;

/// CLA 字节
pub const CLA_ISO: u8 = 0x00;
pub const CLA_PROPRIETARY: u8 = 0x80;

/// APDU INS 指令
pub const INS_SELECT: u8 = 0xA4;
pub const INS_VERIFY: u8 = 0x20;
pub const INS_GET_RESPONSE: u8 = 0xC0;
pub const INS_READ_BINARY_ODD: u8 = 0xB1;
pub const INS_ENUMERATE_OBJECTS: u8 = 0x58;
pub const INS_SIGN: u8 = 0x68;

/// 签名算法参数: P2 = 0x70 (ALGO_EC_RAW，输入 32 字节预哈希摘要)
pub const ALGO_EC_RAW: u8 = 0x70;

/// ISO 7816 状态字 (Status Words)
pub const SW_SUCCESS: u16 = 0x9000;
pub const SW_EOF_TRUNCATED: u16 = 0x6282;
pub const SW_AUTH_FAILED_PREFIX: u16 = 0x63C0; // 63 CX
pub const SW_WRONG_LENGTH: u16 = 0x6700;
pub const SW_SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
pub const SW_PIN_LOCKED: u16 = 0x6983;
pub const SW_REF_DATA_INVALIDATED: u16 = 0x6984;
pub const SW_FILE_NOT_FOUND: u16 = 0x6A82;
pub const SW_REF_DATA_NOT_FOUND: u16 = 0x6A88;
pub const SW_OFFSET_OUT_OF_RANGE: u16 = 0x6B00;
