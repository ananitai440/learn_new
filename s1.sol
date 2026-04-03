// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title EIP712SignatureDemo
 * @notice Demonstrates EIP712 structured data signing + ECDSA verification
 * 
 * USE CASE: A "Voucher System" — Owner signs off-chain vouchers,
 * users redeem them on-chain. No gas from owner. No central server needed.
 * 
 * Real-world analogy: Concert ticket — organizer signs it off-chain,
 * bouncer (contract) verifies it on-chain.
 */
contract EIP712SignatureDemo is EIP712, Ownable {

    // ─────────────────────────────────────────────
    // STEP 1: Define the structured data type
    // Yeh woh data hai jo user sign karega
    // EIP712 isko hash karta hai ek specific format mein
    // ─────────────────────────────────────────────

    struct Voucher {
        address recipient;   // Kaun redeem kar sakta hai
        uint256 amount;      // Kitna claim kar sakta hai
        uint256 nonce;       // Replay attack rokne ke liye (har voucher unique)
        uint256 deadline;    // Kab tak valid hai
    }

    // ─────────────────────────────────────────────
    // STEP 2: TypeHash — EIP712 ka rule
    // Struct ka ek unique fingerprint banate hain
    // Field names + types exact match karne chahiye struct se
    // ─────────────────────────────────────────────

    bytes32 public constant VOUCHER_TYPEHASH = keccak256(
        "Voucher(address recipient,uint256 amount,uint256 nonce,uint256 deadline)"
    );

    // ─────────────────────────────────────────────
    // STATE VARIABLES
    // ─────────────────────────────────────────────

    // Nonce tracking — replay attack protection
    // Ek nonce sirf ek baar use ho sakta hai
    mapping(address => uint256) public nonces;

    // Track karo ki kaun kitna claim kar chuka hai
    mapping(address => uint256) public claimed;

    // ─────────────────────────────────────────────
    // EVENTS
    // ─────────────────────────────────────────────

    event VoucherRedeemed(
        address indexed recipient,
        uint256 amount,
        uint256 nonce
    );

    // ─────────────────────────────────────────────
    // ERRORS — Custom errors (gas efficient, Solidity 0.8+)
    // ─────────────────────────────────────────────

    error InvalidSignature();
    error VoucherExpired();
    error InvalidNonce();
    error ZeroAmount();

    // ─────────────────────────────────────────────
    // CONSTRUCTOR
    // EIP712 ko domain name + version chahiye
    // Yeh domain separator banata hai — ek chain/contract specific fingerprint
    // Isse ek contract ka signature dusre contract pe REUSE nahi ho sakta
    // ─────────────────────────────────────────────

    constructor() 
        EIP712("EIP712Demo", "1")   // name, version
        Ownable(msg.sender) 
    {}

    // ─────────────────────────────────────────────
    // CORE FUNCTION 1: Hash the structured data
    // Yeh internal helper hai
    // Voucher struct ko EIP712 standard ke hisab se hash karta hai
    // ─────────────────────────────────────────────

    function _hashVoucher(Voucher calldata voucher) 
        internal 
        pure 
        returns (bytes32) 
    {
        return keccak256(abi.encode(
            VOUCHER_TYPEHASH,
            voucher.recipient,
            voucher.amount,
            voucher.nonce,
            voucher.deadline
        ));
    }

    // ─────────────────────────────────────────────
    // CORE FUNCTION 2: Get the full EIP712 digest
    // Domain separator + struct hash = final digest
    // Yahi woh value hai jo sign ki jaati hai
    // ─────────────────────────────────────────────

    function getDigest(Voucher calldata voucher) 
        public 
        view 
        returns (bytes32) 
    {
        // _hashTypedDataV4 = OZ ka function
        // Yeh domain separator ko struct hash ke saath combine karta hai
        // Format: keccak256(\x19\x01 + domainSeparator + structHash)
        return _hashTypedDataV4(_hashVoucher(voucher));
    }

    // ─────────────────────────────────────────────
    // CORE FUNCTION 3: Verify signature (view — for testing/frontend)
    // Signature se signer recover karta hai
    // ─────────────────────────────────────────────

    function verifyVoucher(
        Voucher calldata voucher,
        bytes calldata signature
    ) public view returns (address signer) {
        bytes32 digest = getDigest(voucher);
        
        // ECDSA.recover — yeh signature se original signer ka address nikalta hai
        // Agar signature invalid hai → revert karta hai (tryRecover use karo silent failure ke liye)
        signer = ECDSA.recover(digest, signature);
    }

    // ─────────────────────────────────────────────
    // CORE FUNCTION 4: Redeem voucher — MAIN FUNCTION
    // User yahan aata hai apna signed voucher lekar
    // Contract verify karta hai → state update karta hai
    // ─────────────────────────────────────────────

    function redeemVoucher(
        Voucher calldata voucher,
        bytes calldata signature
    ) external {

        // --- CHECKS ---

        // 1. Amount valid hai?
        if (voucher.amount == 0) revert ZeroAmount();

        // 2. Voucher expire toh nahi hua?
        if (block.timestamp > voucher.deadline) revert VoucherExpired();

        // 3. Nonce match karta hai? (replay attack protection)
        //    Har user ka nonce sequentially badhta hai
        //    Agar voucher mein purana nonce hai → reject
        if (voucher.nonce != nonces[voucher.recipient]) revert InvalidNonce();

        // 4. Signature verify karo
        //    Digest banao → recover karo signer → check karo ki owner ne sign kiya
        bytes32 digest = getDigest(voucher);
        address signer = ECDSA.recover(digest, signature);

        if (signer != owner()) revert InvalidSignature();

        // 5. Sirf wahi redeem kar sakta hai jiske liye voucher hai
        if (voucher.recipient != msg.sender) revert InvalidSignature();

        // --- EFFECTS (State changes pehle — reentrancy pattern) ---

        // Nonce increment karo — yeh voucher ab dobara use nahi ho sakta
        nonces[voucher.recipient]++;

        // Claimed amount update karo
        claimed[voucher.recipient] += voucher.amount;

        // --- INTERACTIONS (External calls baad mein) ---

        // Yahan tum ETH send kar sakte ho, token mint kar sakte ho, etc.
        // Is demo mein sirf event emit kar rahe hain
        emit VoucherRedeemed(voucher.recipient, voucher.amount, voucher.nonce);
    }

    // ─────────────────────────────────────────────
    // HELPER: Domain separator expose karo (debugging/frontend ke liye)
    // ─────────────────────────────────────────────

    function getDomainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    // ─────────────────────────────────────────────
    // HELPER: Current nonce check karo kisi ke liye
    // Frontend isse use karta hai voucher banate waqt
    // ─────────────────────────────────────────────

    function getNonce(address user) external view returns (uint256) {
        return nonces[user];
    }
}
