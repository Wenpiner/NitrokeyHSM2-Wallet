package com.nitrokey.wallet.ui

import com.nitrokey.wallet.data.WalletChain
import com.nitrokey.wallet.ui.components.QrAddressParser
import com.nitrokey.wallet.ui.components.QrScanParseResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class QrAddressParserTest {

    private val ethAddr = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
    private val usdtEthContract = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
    private val validTronAddr = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
    private val badChecksumTronAddr = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u"

    @Test
    fun `parses plain EVM addresses on ETH and BSC`() {
        assertEquals(
            QrScanParseResult.Valid(ethAddr),
            QrAddressParser.parse("  $ethAddr \n", WalletChain.ETH),
        )
        assertEquals(
            QrScanParseResult.Valid(ethAddr),
            QrAddressParser.parse(ethAddr, WalletChain.BSC),
        )
    }

    @Test
    fun `parses valid TRON address and rejects invalid checksum`() {
        assertEquals(
            QrScanParseResult.Valid(validTronAddr),
            QrAddressParser.parse(validTronAddr, WalletChain.TRON),
        )
        val bad = QrAddressParser.parse(badChecksumTronAddr, WalletChain.TRON)
        assertTrue(bad is QrScanParseResult.Invalid)
        assertTrue((bad as QrScanParseResult.Invalid).reason.contains("校验和"))
    }

    @Test
    fun `parses EIP-681 plain, pay-prefix, and ERC-20 transfer URIs`() {
        assertEquals(
            QrScanParseResult.Valid(ethAddr),
            QrAddressParser.parse("ethereum:$ethAddr@1?value=1000000000000000000", WalletChain.ETH),
        )
        assertEquals(
            QrScanParseResult.Valid(ethAddr),
            QrAddressParser.parse("ethereum:pay-$ethAddr@1", WalletChain.ETH),
        )
        assertEquals(
            QrScanParseResult.Valid(ethAddr),
            QrAddressParser.parse(
                "ethereum:$usdtEthContract@1/transfer?address=$ethAddr&uint256=15000000",
                WalletChain.ETH,
            ),
        )
    }

    @Test
    fun `rejects ERC-20 transfer URI missing recipient address`() {
        val result = QrAddressParser.parse(
            "ethereum:$usdtEthContract@1/transfer?uint256=1000",
            WalletChain.ETH,
        )
        assertTrue(result is QrScanParseResult.Invalid)
    }

    @Test
    fun `rejects mismatched EIP-681 chainId`() {
        val bscOnEth = QrAddressParser.parse("ethereum:$ethAddr@56", WalletChain.ETH)
        assertTrue(bscOnEth is QrScanParseResult.Invalid)
        assertTrue((bscOnEth as QrScanParseResult.Invalid).reason.contains("56"))

        val ethOnBsc = QrAddressParser.parse("ethereum:$ethAddr@1", WalletChain.BSC)
        assertTrue(ethOnBsc is QrScanParseResult.Invalid)
        assertTrue((ethOnBsc as QrScanParseResult.Invalid).reason.contains("1"))
    }

    @Test
    fun `parses bsc, bnb, and tron schemes`() {
        assertEquals(
            QrScanParseResult.Valid(ethAddr),
            QrAddressParser.parse("bsc:$ethAddr?amount=0.5", WalletChain.BSC),
        )
        assertEquals(
            QrScanParseResult.Valid(ethAddr),
            QrAddressParser.parse("bnb:$ethAddr", WalletChain.BSC),
        )
        assertEquals(
            QrScanParseResult.Valid(validTronAddr),
            QrAddressParser.parse("tron:$validTronAddr?amount=10", WalletChain.TRON),
        )
    }

    @Test
    fun `rejects cross-chain addresses and URIs`() {
        val tronOnEth = QrAddressParser.parse(validTronAddr, WalletChain.ETH)
        assertTrue(tronOnEth is QrScanParseResult.Invalid)

        val tronUriOnBsc = QrAddressParser.parse("tron:$validTronAddr", WalletChain.BSC)
        assertTrue(tronUriOnBsc is QrScanParseResult.Invalid)

        val evmOnTron = QrAddressParser.parse(ethAddr, WalletChain.TRON)
        assertTrue(evmOnTron is QrScanParseResult.Invalid)

        val evmUriOnTron = QrAddressParser.parse("ethereum:$ethAddr@1", WalletChain.TRON)
        assertTrue(evmUriOnTron is QrScanParseResult.Invalid)
    }

    @Test
    fun `rejects empty and non-address QR payloads`() {
        assertTrue(QrAddressParser.parse("   ", WalletChain.ETH) is QrScanParseResult.Invalid)
        assertTrue(QrAddressParser.parse("https://example.com", WalletChain.ETH) is QrScanParseResult.Invalid)
        assertTrue(QrAddressParser.parse("bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", WalletChain.ETH) is QrScanParseResult.Invalid)
    }
}
