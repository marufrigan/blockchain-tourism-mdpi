// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

/**
 * @title GovernanceTimelock
 * @notice Multi-signature, time-locked administrator for PCTF. Registered as the only active
 *         Admin in ParticipantRegistry, it is the only wallet that can change roles or policy.
 * @dev    A change needs `threshold` approvals from distinct signers. Changes that widen access
 *         (registerParticipant, updateRole, setPolicy granting a right) also wait `delay` seconds
 *         after the proposal, so every grant is public before it can take effect and any single
 *         signer can cancel it in that window. Changes that only remove access
 *         (revokeParticipant, setPolicy withdrawing a right) take effect once approved, so an
 *         emergency revocation is not delayed. Calls are limited to the registry and the
 *         record manager.
 */
contract GovernanceTimelock {
    bytes4 private constant REVOKE = bytes4(keccak256("revokeParticipant(address)"));
    bytes4 private constant SET_POLICY = bytes4(keccak256("setPolicy(uint8,uint8,uint8,bool)"));

    struct Proposal {
        address target;
        bytes data;
        uint64 eta;
        uint8 approvals;
        bool executed;
        bool cancelled;
    }

    mapping(address => bool) public isSigner;
    mapping(address => bool) public isTarget;
    uint8 public immutable threshold;
    uint64 public immutable delay;
    Proposal[] private proposals;
    mapping(uint256 => mapping(address => bool)) public approvedBy;

    event Proposed(uint256 indexed id, address indexed proposer, address target, bytes data, uint64 eta, bool restrictive);
    event Approved(uint256 indexed id, address indexed signer, uint8 approvals);
    event Cancelled(uint256 indexed id, address indexed signer);
    event Executed(uint256 indexed id, address indexed signer);

    modifier onlySigner() {
        require(isSigner[msg.sender], "Gov: not a signer");
        _;
    }

    constructor(address[] memory signers, uint8 threshold_, uint64 delay_, address[] memory targets) {
        require(threshold_ >= 1 && threshold_ <= signers.length, "Gov: bad threshold");
        for (uint256 i = 0; i < signers.length; i++) {
            require(signers[i] != address(0) && !isSigner[signers[i]], "Gov: bad signer");
            isSigner[signers[i]] = true;
        }
        for (uint256 i = 0; i < targets.length; i++) isTarget[targets[i]] = true;
        threshold = threshold_;
        delay = delay_;
    }

    /// @dev True when the call can only remove access. Anything else, including malformed data,
    ///      counts as widening and therefore waits for the delay. The result is recorded in the
    ///      Proposed event.
    ///      Reads the selector and, for setPolicy, the last argument word directly, with an
    ///      exact length check, instead of slicing and abi-decoding the calldata.
    function _isRestrictive(bytes calldata data) internal pure returns (bool) {
        if (data.length < 4) return false;
        bytes4 sel = bytes4(data[0]) | (bytes4(data[1]) >> 8) | (bytes4(data[2]) >> 16) | (bytes4(data[3]) >> 24);
        if (sel == REVOKE) return data.length == 36;
        if (sel == SET_POLICY && data.length == 132) {
            uint256 allowed = 0;
            for (uint256 j = 100; j < 132; j++) allowed = (allowed << 8) | uint8(data[j]);
            return allowed == 0;
        }
        return false;
    }

    function propose(address target, bytes calldata data) external onlySigner returns (uint256 id) {
        require(isTarget[target], "Gov: target not allowed");
        bool restrictive = _isRestrictive(data);
        uint64 eta = uint64(block.timestamp) + (restrictive ? 0 : delay);
        proposals.push(Proposal(target, data, eta, 0, false, false));
        id = proposals.length - 1;
        emit Proposed(id, msg.sender, target, data, eta, restrictive);
        _approve(id);
    }

    function approve(uint256 id) external onlySigner {
        _approve(id);
    }

    function _approve(uint256 id) private {
        Proposal storage p = proposals[id];
        require(!p.executed && !p.cancelled, "Gov: closed");
        require(!approvedBy[id][msg.sender], "Gov: already approved");
        approvedBy[id][msg.sender] = true;
        p.approvals += 1;
        emit Approved(id, msg.sender, p.approvals);
    }

    /// @notice Any single signer can stop a pending change.
    function cancel(uint256 id) external onlySigner {
        Proposal storage p = proposals[id];
        require(!p.executed && !p.cancelled, "Gov: closed");
        p.cancelled = true;
        emit Cancelled(id, msg.sender);
    }

    function execute(uint256 id) external onlySigner {
        Proposal storage p = proposals[id];
        require(!p.executed && !p.cancelled, "Gov: closed");
        require(p.approvals >= threshold, "Gov: not enough approvals");
        require(block.timestamp >= p.eta, "Gov: time lock");
        p.executed = true;
        emit Executed(id, msg.sender); // reverted together with the call if the call fails
        (bool ok, bytes memory ret) = p.target.call(p.data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    function proposalCount() external view returns (uint256) {
        return proposals.length;
    }

    function getProposal(uint256 id)
        external
        view
        returns (address target, bytes memory data, uint64 eta, uint8 approvals, bool executed, bool cancelled)
    {
        Proposal storage p = proposals[id];
        return (p.target, p.data, p.eta, p.approvals, p.executed, p.cancelled);
    }
}
