//===- AuxDataSchema.hpp ----------------------------------------*- C++ -*-===//
//
//  Copyright (C) 2020 GrammaTech, Inc.
//
//  This code is licensed under the MIT license. See the LICENSE file in the
//  project root for license terms.
//
//  This project is sponsored by the Office of Naval Research, One Liberty
//  Center, 875 N. Randolph Street, Arlington, VA 22203 under contract #
//  N68335-17-C-0700.  The content of the information does not necessarily
//  reflect the position or policy of the Government and no official
//  endorsement should be inferred.
//
//===----------------------------------------------------------------------===//
#ifndef GTIRB_PPRINTER_AUXDATASCHEMA_HPP
#define GTIRB_PPRINTER_AUXDATASCHEMA_HPP

#include <gtirb/gtirb.hpp>
#include <map>
#include <string>
#include <tuple>
#include <vector>

/// \file AuxDataSchema.hpp
/// \ingroup AUXDATA_GROUP
/// \brief AuxData types used by gtirb_pprinter that are not sanctioned.
/// \see AUXDATA_GROUP

namespace gtirb {
namespace schema {

/// \brief Auxiliary data covering data object encoding specifiers.
struct Encodings {
  static constexpr const char* Name = "encodings";
  typedef std::map<gtirb::UUID, std::string> Type;
};

/// \brief Auxiliary data covering section properties.
struct SectionProperties {
  static constexpr const char* Name = "sectionProperties";
  typedef std::map<gtirb::UUID, std::tuple<uint64_t, uint64_t>> Type;
};

/// \brief Auxiliary data covering cfi directives.
struct CfiDirectives {
  static constexpr const char* Name = "cfiDirectives";
  typedef std::map<
      gtirb::Offset,
      std::vector<std::tuple<std::string, std::vector<int64_t>, gtirb::UUID>>>
      Type;
};

/// \brief Auxiliary data that includes names of necessary libraries.
struct Libraries {
  static constexpr const char* Name = "libraries";
  typedef std::vector<std::string> Type;
};

/// \brief Auxiliary data that includes names of necessary library paths.
struct LibraryPaths {
  static constexpr const char* Name = "libraryPaths";
  typedef std::vector<std::string> Type;
};

/// \brief Auxiliary data for Windows data directories.
struct DataDirectories {
  static constexpr const char* Name = "dataDirectories";
  typedef std::vector<std::tuple<std::string, uint64_t, uint64_t>> Type;
};

/// \brief Auxiliary data for PE data-directory names, addresses, and sizes.
struct PPrinterPeDataDirectories {
  static constexpr const char* Name = "peDataDirectories";
  typedef std::vector<std::tuple<std::string, uint64_t, uint64_t>> Type;
};

/// \brief MASM source-level address aliases that must remain distinct symbols.
struct MasmAddressAliases {
  static constexpr const char* Name = "masmAddressAliases";
  typedef std::map<gtirb::UUID, gtirb::UUID> Type;
};

/// \brief MASM aliases emitted relative to a distinct anchor symbol.
struct MasmPCRelativeAliases {
  static constexpr const char* Name = "masmPCRelativeAliases";
  typedef std::map<gtirb::UUID, gtirb::UUID> Type;
};

/// \brief MASM aliases emitted at exact byte-interval offsets.
struct MasmPCRelativeOffsets {
  static constexpr const char* Name = "masmPCRelativeOffsets";
  typedef std::map<gtirb::UUID, gtirb::Offset> Type;
};

/// \brief Conditional branches emitted relative to the current MASM PC.
struct MasmPCRelativeBranches {
  static constexpr const char* Name = "masmPCRelativeBranches";
  typedef std::map<gtirb::Offset, uint64_t> Type;
};

/// \brief Leading redundant x64 DS prefixes emitted as one-byte MASM NOPs.
struct MasmRedundantPrefixNops {
  static constexpr const char* Name = "masmRedundantPrefixNops";
  typedef std::map<gtirb::Offset, uint64_t> Type;
};

/// \brief MASM symbols emitted as `name = $` instead of labels.
struct MasmPCEquates {
  static constexpr const char* Name = "masmPCEquates";
  typedef std::set<gtirb::UUID> Type;
};

/// \brief MASM concrete data directive widths at exact byte-interval offsets.
struct MasmDataTypes {
  static constexpr const char* Name = "masmDataTypes";
  typedef std::map<gtirb::Offset, uint64_t> Type;
};

/// \brief Data symbols that MASM should emit as standalone LABEL BYTE rows.
struct MasmByteLabels {
  static constexpr const char* Name = "masmByteLabels";
  typedef std::set<gtirb::UUID> Type;
};

/// \brief Data symbols printed inline with their first MASM data directive.
struct MasmInlineDataSymbols {
  static constexpr const char* Name = "masmInlineDataSymbols";
  typedef std::set<gtirb::UUID> Type;
};

/// \brief Inline data symbols whose byte-list directive must use DB spelling.
struct MasmInlineDBSymbols {
  static constexpr const char* Name = "masmInlineDBSymbols";
  typedef std::set<gtirb::UUID> Type;
};

/// \brief Code symbols printed inline with their first MASM instruction.
struct MasmInlineCodeSymbols {
  static constexpr const char* Name = "masmInlineCodeSymbols";
  typedef std::set<gtirb::UUID> Type;
};

/// \brief IMAGEREL expressions whose nonzero addends must be emitted by MASM.
struct MasmImageRelativeAddends {
  static constexpr const char* Name = "masmImageRelativeAddends";
  typedef std::set<gtirb::Offset> Type;
};

/// \brief MASM concrete data rows preserved as grouped values or DUP forms.
struct MasmDataGroups {
  static constexpr const char* Name = "masmDataGroups";
  typedef std::map<gtirb::Offset,
                   std::tuple<uint64_t, uint64_t, uint64_t>> Type;
};

/// \brief Fixed zero padding emitted before selected MASM blocks.
struct MasmFixedPadding {
  static constexpr const char* Name = "masmFixedPadding";
  typedef std::map<gtirb::UUID, uint64_t> Type;
};

/// \brief One-byte NOP mnemonics emitted before selected MASM blocks.
struct MasmFixedNops {
  static constexpr const char* Name = "masmFixedNops";
  typedef std::map<gtirb::UUID, uint64_t> Type;
};

/// \brief Zero data blocks that MASM should render as explicit BYTE rows.
struct MasmExplicitByteBlocks {
  static constexpr const char* Name = "masmExplicitByteBlocks";
  typedef std::set<gtirb::Offset> Type;
};

/// \brief Auxiliary data for the UUIDs of imported symbols in a PE file.
struct PeImportedSymbols {
  static constexpr const char* Name = "peImportedSymbols";
  typedef std::vector<gtirb::UUID> Type;
};

/// \brief Auxiliary data for the UUIDs of exported symbols in a PE file.
struct PeExportedSymbols {
  static constexpr const char* Name = "peExportedSymbols";
  typedef std::vector<gtirb::UUID> Type;
};

/// \brief Auxiliary data for the UUIDs of PE exception handlers.
struct PeSafeExceptionHandlers {
  static constexpr const char* Name = "peSafeExceptionHandlers";
  typedef std::set<gtirb::UUID> Type;
};

/// \brief Auxiliary data for extra symbol info.
struct ElfSymbolInfo {
  static constexpr const char* Name = "elfSymbolInfo";
  typedef std::map<gtirb::UUID, std::tuple<uint64_t, std::string, std::string,
                                           std::string, uint64_t>>
      Type;
};

/// \brief Auxiliary data that stores the size of symbolic expressions.
struct SymbolicExpressionSizes {
  static constexpr const char* Name = "symbolicExpressionSizes";
  typedef std::map<gtirb::Offset, uint64_t> Type;
};

/// \brief Auxiliary data describing a binary's type.
struct BinaryType {
  static constexpr const char* Name = "binaryType";
  typedef std::vector<std::string> Type;
};

/// \brief Auxiliary data representing the export table of a PE file.
struct ExportEntries {
  static constexpr const char* Name = "peExportEntries";
  // Tuples of the form {Address, Ordinal, Name}.
  typedef std::vector<std::tuple<uint64_t, int64_t, std::string>> Type;
};

/// \brief Auxiliary data representing the import table of a PE file.
struct ImportEntries {
  static constexpr const char* Name = "peImportEntries";
  // Tuples of the form {Iat_address, Ordinal, Function, Library}.
  typedef std::vector<std::tuple<uint64_t, int64_t, std::string, std::string>>
      Type;
};

// \brief List on PE Resources in the form <header, data_offset, data_length
struct PEResources {
  static constexpr const char* Name = "peResources";
  typedef std::vector<std::tuple<std::vector<uint8_t>, gtirb::Offset, uint64_t>>
      Type;
};

/// ElfSymbolTabIdxInfo is a vector of tuples of the form {Name, Index}.
using ElfSymbolTabIdxInfoEntry = std::vector<std::tuple<std::string, uint64_t>>;

/// \brief Auxiliary data for extra symbol info.
struct ElfSymbolTabIdxInfo {
  static constexpr const char* Name = "elfSymbolTabIdxInfo";
  typedef std::map<gtirb::UUID, ElfSymbolTabIdxInfoEntry> Type;
};

} // namespace schema

namespace provisional_schema {

// Type descriptors used by gtirb-types
typedef std::variant<
    uint64_t,                                          // Unknown{Width}
    std::tuple<uint8_t>,                               // Bool
    std::tuple<int8_t, uint64_t>,                      // Int{Signed, Width}
    uint64_t,                                          // Char{Width}
    uint64_t,                                          // Float{Width}
    std::tuple<gtirb::UUID, std::vector<gtirb::UUID>>, // Function{ReturnType,
                                                       // ArgumentTypes}
    gtirb::UUID,                                       // Pointer{Type}
    std::tuple<gtirb::UUID, uint64_t>,                 // Array {Type, Size}
    std::tuple<uint64_t,
               std::vector<std::tuple<uint64_t, gtirb::UUID>>>, // Struct {Size,
                                                                // Fields}
    std::tuple<uint8_t>,                                        // Void
    gtirb::UUID>                                                // Alias {Type}
    GtirbType;

struct TypeTable {
  // Map assigning each type used a UUID
  static constexpr const char* Name = "typeTable";
  typedef std::map<gtirb::UUID, GtirbType> Type;
};

struct PrototypeTable {
  // Map from UUIDs of functions to UUIDs for their types in typeTable
  static constexpr const char* Name = "prototypeTable";
  typedef std::map<gtirb::UUID, gtirb::UUID> Type;
};

} // namespace provisional_schema

} // namespace gtirb

#endif // GTIRB_PPRINTER_AUXDATASCHEMA_HPP
