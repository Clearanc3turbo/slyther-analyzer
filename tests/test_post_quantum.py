import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_post_quantum_contract_declares_mint_signature_storage():
    contract = (ROOT / "contracts" / "PostQuantumERC721.sol").read_text(encoding="utf-8")

    assert "function mint(address to, bytes calldata sphincsPlusSignature)" in contract
    assert "_postQuantumSignatures[tokenId] = sphincsPlusSignature;" in contract
    assert "function tokenURI(uint256 tokenId)" in contract


def test_post_quantum_metadata_names_sphincs_plus():
    metadata = json.loads(
        (ROOT / "metadata" / "post-quantum.json").read_text(encoding="utf-8")
    )

    assert metadata["name"] == "Post Quantum"
    assert any(
        attribute["trait_type"] == "Post-quantum algorithm"
        and attribute["value"] == "SPHINCS+"
        for attribute in metadata["attributes"]
    )


def test_sepolia_mint_script_requires_secrets_from_environment():
    script = (ROOT / "scripts" / "mint-post-quantum.sh").read_text(encoding="utf-8")

    assert "SEPOLIA_RPC_URL" in script
    assert "DEPLOYER_PRIVATE_KEY" in script
    assert "SPHINCS_SIGNATURE_HEX" in script
    assert "CONTRACT_ADDRESS" in script
