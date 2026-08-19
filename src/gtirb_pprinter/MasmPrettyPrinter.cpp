//===- MasmPrinter.cpp ------------------------------------------*- C++ -*-===//
//
//  Copyright (C) 2019 GrammaTech, Inc.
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

#include "MasmPrettyPrinter.hpp"

#include "AuxDataSchema.hpp"
#include "AuxDataUtils.hpp"
#include "FileUtils.hpp"
#include "StringUtils.hpp"
#include "regex"
#include <algorithm>
#include <boost/algorithm/string/replace.hpp>
#include <unordered_set>

namespace gtirb_pprint {

std::string MasmSyntax::formatSectionName(const std::string& S) const {
  // Valid MASM identifiers are describe as ...
  // Max Length:                                            247
  //    Grammar:          id ::= alpha | id alpha | id decdigit
  //                    alpa ::= a-z | A-Z | @ _ $ ?
  //                decdigit ::= 0-9
  std::string Name(S);
  // Rewrite standard dot-prefixed names by convention,
  //   e.g.  '.text` to `_TEXT'
  if (Name[0] == '.') {
    Name[0] = '_';
    Name = ascii_str_toupper(Name);
  }
  // Truncate long section Names.
  if (Name.length() > 247) {
    Name.resize(247);
  }
  // Replace non-alpha characters with '?' characters.
  for (size_t I = 0; I < Name.size(); I++) {
    switch (Name[I]) {
    case '@':
    case '_':
    case '$':
    case '?':
      continue;
    default:
      if (!std::isalnum(Name[I])) {
        Name[I] = '?';
      }
      continue;
    }
  }
  return Name;
}

std::string MasmSyntax::formatFunctionName(const std::string& x) const {
  std::string name(x);
  if (name[0] == '.')
    name[0] = '$';
  return name;
}

std::string MasmSyntax::sanitizeSymbolName(const std::string& x) const {
  // MASM reserves additional keywords on top of what GAS Intel syntax
  // needs; most notably "div" is invalid in MASM but fine in GAS.
  static const std::unordered_set<std::string> MasmExtra{
      "div",
  };

  std::string Lower = ascii_str_tolower(x);
  if (MasmExtra.count(Lower)) {
    return x + "_renamed";
  }
  // Fall back to the base-class register / hex-literal checks.
  return Syntax::sanitizeSymbolName(x);
}

std::string MasmSyntax::formatSymbolName(const std::string& x) const {
  std::string name = this->sanitizeSymbolName(x);
  if (name[0] == '.')
    name[0] = '$';
  return name;
}

MasmPrettyPrinter::MasmPrettyPrinter(gtirb::Context& context_,
                                     const gtirb::Module& module_,
                                     const MasmSyntax& syntax_,

                                     const PrintingPolicy& policy_)
    : PePrettyPrinter(context_, module_, syntax_, policy_),
      masmSyntax(syntax_) {
  // Setup Capstone.
  cs_mode Mode = CS_MODE_64;
  if (module.getISA() == gtirb::ISA::IA32) {
    Mode = CS_MODE_32;
  }
  [[maybe_unused]] cs_err err = cs_open(CS_ARCH_X86, Mode, &this->csHandle);
  assert(err == CS_ERR_OK && "Capstone failure");

  // TODO: Evaluate this syntax option.
  // cs_option(this->csHandle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_MASM);
  BaseAddress = module.getPreferredAddr();
  auto ImageBaseName =
      module.getISA() == gtirb::ISA::IA32 ? "___ImageBase" : "__ImageBase";
  if (auto It = module.findSymbols(ImageBaseName); !It.empty()) {
    ImageBase = &*It.begin();
  }

  if (auto* Block = module.getEntryPoint(); Block && Block->getAddress()) {
    auto It = module.findSymbols(*Block->getAddress());
    EntryPoint = &*It.begin();
  }

  for (const auto& UUID : aux_data::getPeImportedSymbols(module)) {
    Imports.insert(UUID);
  }

  for (const auto& UUID : aux_data::getPeExportedSymbols(module)) {
    Exports.insert(UUID);
  }

  DataTypes = module.getAuxData<gtirb::schema::MasmDataTypes>();
  if (const auto* Labels =
          module.getAuxData<gtirb::schema::MasmByteLabels>())
    ByteLabels.insert(Labels->begin(), Labels->end());
  if (const auto* Symbols =
          module.getAuxData<gtirb::schema::MasmInlineDataSymbols>()) {
    for (const auto& UUID : *Symbols) {
      const auto* Symbol = gtirb::dyn_cast_or_null<gtirb::Symbol>(
          gtirb::Node::getByUUID(context, UUID));
      const auto* Block =
          Symbol ? Symbol->getReferent<gtirb::DataBlock>() : nullptr;
      if (!Symbol || !Block || Symbol->getAtEnd() ||
          !InlineDataSymbols.emplace(Block->getUUID(), Symbol).second)
        throw std::runtime_error(
            "invalid or duplicate masmInlineDataSymbols marker");
      InlineDataSymbolUUIDs.insert(UUID);
    }
  }
  if (const auto* Symbols =
          module.getAuxData<gtirb::schema::MasmInlineDBSymbols>())
    InlineDBSymbolUUIDs.insert(Symbols->begin(), Symbols->end());
  if (const auto* Symbols =
          module.getAuxData<gtirb::schema::MasmInlineCodeSymbols>()) {
    for (const auto& UUID : *Symbols) {
      const auto* Symbol = gtirb::dyn_cast_or_null<gtirb::Symbol>(
          gtirb::Node::getByUUID(context, UUID));
      const auto* Block =
          Symbol ? Symbol->getReferent<gtirb::CodeBlock>() : nullptr;
      if (!Symbol || !Block || Symbol->getAtEnd() ||
          !InlineCodeSymbols.emplace(Block->getUUID(), Symbol).second)
        throw std::runtime_error(
            "invalid or duplicate masmInlineCodeSymbols marker");
      InlineCodeSymbolUUIDs.insert(UUID);
    }
  }
  ImageRelativeAddendOffsets =
      module.getAuxData<gtirb::schema::MasmImageRelativeAddends>();
  if (const auto* Groups =
          module.getAuxData<gtirb::schema::MasmDataGroups>()) {
    for (const auto& [GroupOffset, Description] : *Groups) {
      const auto* Interval = gtirb::dyn_cast_or_null<gtirb::ByteInterval>(
          gtirb::Node::getByUUID(context, GroupOffset.ElementId));
      if (Interval)
        DataGroups[Interval].emplace(GroupOffset.Displacement, Description);
    }
  }
  ExplicitByteBlocks =
      module.getAuxData<gtirb::schema::MasmExplicitByteBlocks>();
  if (const auto* Padding =
          module.getAuxData<gtirb::schema::MasmFixedPadding>()) {
    FixedPadding.insert(Padding->begin(), Padding->end());
  }
  if (const auto* Nops =
          module.getAuxData<gtirb::schema::MasmFixedNops>())
    FixedNops.insert(Nops->begin(), Nops->end());

  if (const auto* Aliases =
          module.getAuxData<gtirb::schema::MasmAddressAliases>()) {
    for (const auto& [AliasUUID, CanonicalUUID] : *Aliases) {
      const auto* Alias = gtirb::dyn_cast_or_null<gtirb::Symbol>(
          gtirb::Node::getByUUID(context, AliasUUID));
      const auto* Canonical = gtirb::dyn_cast_or_null<gtirb::Symbol>(
          gtirb::Node::getByUUID(context, CanonicalUUID));
      if (!Alias || !Canonical || !Alias->getAddress() ||
          Alias->getAddress() != Canonical->getAddress()) {
        continue;
      }
      AddressAliases.emplace(Alias->getUUID(), Canonical);
      OrderedAddressAliases.emplace_back(Alias, Canonical);
    }
  }
  std::sort(OrderedAddressAliases.begin(), OrderedAddressAliases.end(),
            [](const auto& Left, const auto& Right) {
              const uint64_t LeftAddress =
                  static_cast<uint64_t>(*Left.first->getAddress());
              const uint64_t RightAddress =
                  static_cast<uint64_t>(*Right.first->getAddress());
              return std::tie(LeftAddress, Left.first->getName()) <
                     std::tie(RightAddress, Right.first->getName());
            });

  if (const auto* Aliases =
          module.getAuxData<gtirb::schema::MasmPCRelativeAliases>()) {
    for (const auto& [AliasUUID, AnchorUUID] : *Aliases) {
      const auto* Alias = gtirb::dyn_cast_or_null<gtirb::Symbol>(
          gtirb::Node::getByUUID(context, AliasUUID));
      const auto* Anchor = gtirb::dyn_cast_or_null<gtirb::Symbol>(
          gtirb::Node::getByUUID(context, AnchorUUID));
      if (!Alias || !Anchor || !Alias->getAddress() ||
          !Anchor->getAddress() || Alias == Anchor) {
        continue;
      }
      PCRelativeAliases.insert(Alias->getUUID());
      PCRelativeAliasesByAnchor[Anchor->getUUID()].push_back(Alias);
    }
    for (auto& [Anchor, RelativeAliases] : PCRelativeAliasesByAnchor) {
      (void)Anchor;
      std::sort(RelativeAliases.begin(), RelativeAliases.end(),
                [](const auto* Left, const auto* Right) {
                  const uint64_t LeftAddress =
                      static_cast<uint64_t>(*Left->getAddress());
                  const uint64_t RightAddress =
                      static_cast<uint64_t>(*Right->getAddress());
                  return std::tie(LeftAddress, Left->getName()) <
                         std::tie(RightAddress, Right->getName());
                });
    }
  }
  if (const auto* Aliases =
          module.getAuxData<gtirb::schema::MasmPCRelativeOffsets>()) {
    for (const auto& [AliasUUID, AnchorOffset] : *Aliases) {
      const auto* Alias = gtirb::dyn_cast_or_null<gtirb::Symbol>(
          gtirb::Node::getByUUID(context, AliasUUID));
      const auto* Interval = gtirb::dyn_cast_or_null<gtirb::ByteInterval>(
          gtirb::Node::getByUUID(context, AnchorOffset.ElementId));
      if (!Alias || !Alias->getAddress() || !Interval) continue;
      PCRelativeAliases.insert(Alias->getUUID());
      PCRelativeAliasesByOffset[Interval][AnchorOffset.Displacement].push_back(
          Alias);
    }
    for (auto& [Interval, ByDisplacement] : PCRelativeAliasesByOffset) {
      (void)Interval;
      for (auto& [Displacement, RelativeAliases] : ByDisplacement) {
        (void)Displacement;
        std::sort(RelativeAliases.begin(), RelativeAliases.end(),
                  [](const auto* Left, const auto* Right) {
                    const uint64_t LeftAddress =
                        static_cast<uint64_t>(*Left->getAddress());
                    const uint64_t RightAddress =
                        static_cast<uint64_t>(*Right->getAddress());
                    return std::tie(LeftAddress, Left->getName()) <
                           std::tie(RightAddress, Right->getName());
                  });
      }
    }
  }
  if (const auto* Branches =
          module.getAuxData<gtirb::schema::MasmPCRelativeBranches>()) {
    for (const auto& [Offset, Width] : *Branches) {
      const auto* Interval = gtirb::dyn_cast_or_null<gtirb::ByteInterval>(
          gtirb::Node::getByUUID(context, Offset.ElementId));
      if (!Interval || !Interval->getAddress()) continue;
      PCRelativeBranches.emplace(
          static_cast<uint64_t>(*Interval->getAddress()) + Offset.Displacement,
          Width);
    }
  }
  if (const auto* PrefixNops =
          module.getAuxData<gtirb::schema::MasmRedundantPrefixNops>()) {
    for (const auto& [Offset, Count] : *PrefixNops) {
      const auto* Interval = gtirb::dyn_cast_or_null<gtirb::ByteInterval>(
          gtirb::Node::getByUUID(context, Offset.ElementId));
      if (!Interval || !Interval->getAddress())
        continue;
      RedundantPrefixNops.emplace(
          static_cast<uint64_t>(*Interval->getAddress()) + Offset.Displacement,
          Count);
    }
  }
  if (const auto* Equates =
          module.getAuxData<gtirb::schema::MasmPCEquates>()) {
    PCEquates.insert(Equates->begin(), Equates->end());
  }
}

void MasmPrettyPrinter::printIncludes(std::ostream& os) {
  for (const auto& Library : aux_data::getLibraries(module)) {
    // Include import libs later generated using synthesized DEF files passed
    // through lib.exe.  Have observed .dll and .drv files
    os << "INCLUDELIB " << gtirb_bprint::replaceExtension(Library, ".lib")
       << '\n';
  }
  os << '\n';
}

std::string
MasmPrettyPrinter::getSymbolName(const gtirb::Symbol& Symbol) const {

  std::string Name = PrettyPrinterBase::getSymbolName(Symbol);
  // In case of IA32, the MSVC compiler decorates symbols according to the
  // source language and calling convention. C++ names are mangled and begin
  // with `?`. MSVC generates C-language object files that contain decorated
  // symbols; we rename symbols in the assembly listing to emulate this
  // behavior.
  // To export symbols, we generate a `.def` file, generate an exports file
  // (.exp) from that file, and pass it to the linker. Empirically, using
  // undecorated names in the `.def` file results in an exports file with
  // names decorated with a prefixed underscore. If the symbols haven't been
  // decorated in the assembly, the linker fails to find the symbols with an
  // "unresolved external symbol" error.
  // We assume any symbol that does not begin with `?` is `__cdecl` and
  // prefix an underscore to ensure we can link correctly.
  // See https://learn.microsoft.com/en-us/cpp/build/reference/decorated-names
  // for more details.
  if (module.getISA() == gtirb::ISA::IA32 && Name[0] != '?') {
    bool Imported = Imports.count(Symbol.getUUID()) > 0;
    bool Exported = Exports.count(Symbol.getUUID()) > 0;
    if (Imported || Exported) {
      return "_" + Name;
    } else {
      return Name;
    }
  } else {
    return Name;
  }
}

void MasmPrettyPrinter::printExterns(std::ostream& os) {
  // Declare EXTERN symbols
  std::set<std::string> Externs;
  auto Forwarding = aux_data::getSymbolForwarding(module);
  if (Forwarding.empty()) {
    return;
  }

  for (auto& Forward : Forwarding) {
    if (const auto* Symbol = gtirb::dyn_cast_or_null<gtirb::Symbol>(
            gtirb::Node::getByUUID(context, Forward.second))) {
      std::string Name = getSymbolName(*Symbol);
      Externs.insert(Name);
    }
  }

  for (auto& Name : Externs) {
    // Since we don't know up front if the references to an export are direct,
    // indirect, or both, we will define both as extern conservatively.  This
    // should have no impact at runtime, and both with be defined in the
    // import library regardless.
    os << masmSyntax.extrn() << " "
       << "__imp_" << Name << ":PROC\n";
    os << masmSyntax.extrn() << " " << Name << ":PROC\n";
  }

  os << '\n';

  if (const auto Handlers = aux_data::getPeSafeExceptionHandlers(module);
      Handlers.size() > 0) {

    // Print synthetic linker variables.
    os << masmSyntax.extrn() << " ___safe_se_handler_table:PTR\n";
    os << masmSyntax.extrn() << " ___safe_se_handler_count:BYTE\n";
    os << '\n';

    // Print macro definition of the load config data directory.
    os << "IMAGE_LOAD_CONFIG_DIRECTORY32 STRUCT \n"
       << "Size_                         DWORD ? \n"
       << "TimeDateStamp                 DWORD ? \n"
       << "MajorVersion                  WORD  ? \n"
       << "MinorVersion                  WORD  ? \n"
       << "GlobalFlagsClear              DWORD ? \n"
       << "GlobalFlagsSet                DWORD ? \n"
       << "CriticalSectionDefaultTimeout DWORD ? \n"
       << "DeCommitFreeBlockThreshold    DWORD ? \n"
       << "DeCommitTotalFreeThreshold    DWORD ? \n"
       << "LockPrefixTable               DWORD ? \n"
       << "MaximumAllocationSize         DWORD ? \n"
       << "VirtualMemoryThreshold        DWORD ? \n"
       << "ProcessHeapFlags              DWORD ? \n"
       << "ProcessAffinityMask           DWORD ? \n"
       << "CSDVersion                    WORD  ? \n"
       << "Reserved1                     WORD  ? \n"
       << "EditList                      DWORD ? \n"
       << "SecurityCookie                DWORD 0 \n"
       << "SEHandlerTable                DWORD ? \n"
       << "SEHandlerCount                DWORD ? \n"
       << "IMAGE_LOAD_CONFIG_DIRECTORY32 ENDS \n";

    os << '\n';

    // Print the synthetic `_load_config_used' declaration.
    os << "_RDATA SEGMENT READ 'DATA'\n\n"
       << "PUBLIC __load_config_used\n"
       << "__load_config_used IMAGE_LOAD_CONFIG_DIRECTORY32 {\\\n"
       << "    SIZEOF IMAGE_LOAD_CONFIG_DIRECTORY32,\n"
       << "    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,\n"
       << "    OFFSET ___safe_se_handler_table,\n"
       << "    OFFSET ___safe_se_handler_count\\\n"
       << "}\n\n"
       << "_RDATA ENDS\n";

    os << '\n';
  }

  os << masmSyntax.extrn() << " "
     << (module.getISA() == gtirb::ISA::IA32 ? "___ImageBase" : "__ImageBase")
     << ":BYTE\n";

  os << '\n';
}

void MasmPrettyPrinter::printHeader(std::ostream& os) {
  if (module.getISA() == gtirb::ISA::IA32) {
    os << ".686p\n"
       << ".XMM\n"
       << ".MODEL FLAT\n"
       << "ASSUME FS:NOTHING\n"
       << "ASSUME GS:NOTHING\n"
       << "\n";
  }
  printIncludes(os);

  bool UsesDotName = false;
  bool PrintsLinkerInfo = false;
  for (const auto& Section : module.sections()) {
    if (isLinkerInfoSection(Section) && !shouldSkip(policy, Section)) {
      PrintsLinkerInfo = true;
      UsesDotName |= !Section.getName().empty() &&
                     Section.getName().front() == '.';
    }
  }
  if (UsesDotName) {
    os << "OPTION DOTNAME\n";
  }
  if (PrintsLinkerInfo) {
    for (const auto& Section : module.sections()) {
      if (isLinkerInfoSection(Section) && !shouldSkip(policy, Section)) {
        PrettyPrinterBase::printSection(os, Section);
      }
    }
    os << '\n';
  }

  printExterns(os);
  if (EntryPoint) {
    os << masmSyntax.global() << " " << (*EntryPoint)->getName() << "\n";
  }
}

bool
MasmPrettyPrinter::isLinkerInfoSection(const gtirb::Section& Section) const {
  if (const auto Properties = aux_data::getSectionProperties(Section)) {
    return (std::get<1>(*Properties) & IMAGE_SCN_LNK_INFO) != 0;
  }
  return false;
}

bool MasmPrettyPrinter::isExceptionDirectorySection(
    const gtirb::Section& Section) const {
  const auto* Directories =
      module.getAuxData<gtirb::schema::PPrinterPeDataDirectories>();
  const auto Address = Section.getAddress();
  const auto Size = Section.getSize();
  if (!Directories || !Address || !Size) {
    return false;
  }
  const uint64_t SectionAddress = static_cast<uint64_t>(*Address);
  for (const auto& [Name, DirectoryAddress, DirectorySize] : *Directories) {
    if (Name == "EXCEPTION_TABLE" && DirectorySize != 0 &&
        DirectoryAddress == SectionAddress && DirectorySize == *Size) {
      return true;
    }
  }
  return false;
}

bool MasmPrettyPrinter::isThreadLocalSection(
    const gtirb::Section& Section) const {
  return Section.isFlagSet(gtirb::SectionFlag::ThreadLocal);
}

std::string MasmPrettyPrinter::getMasmSectionName(
    const gtirb::Section& Section) const {
  if (isLinkerInfoSection(Section) && !Section.getName().empty() &&
      Section.getName().front() == '.') {
    return Section.getName();
  }
  return syntax.formatSectionName(Section.getName());
}

std::optional<std::string> MasmPrettyPrinter::getMasmSectionAlias(
    const gtirb::Section& Section) const {
  if (isExceptionDirectorySection(Section)) {
    return ".pdata";
  }
  if (isThreadLocalSection(Section)) {
    if (Section.getName().rfind(".tls", 0) == 0) {
      return Section.getName();
    }
    return ".tls";
  }
  return std::nullopt;
}

std::optional<uint64_t> MasmPrettyPrinter::getMasmSegmentAlignment(
    const gtirb::Section& Section) {
  if (!isThreadLocalSection(Section)) {
    return std::nullopt;
  }
  uint64_t MaxAlignment = 0;
  for (const auto& Block : Section.blocks()) {
    if (const auto* DB = gtirb::dyn_cast<gtirb::DataBlock>(&Block)) {
      if (const auto Alignment = PrettyPrinterBase::getAlignment(*DB)) {
        MaxAlignment = std::max(MaxAlignment, *Alignment);
      }
    }
  }
  if (MaxAlignment > 0 && MaxAlignment <= 8192 &&
      (MaxAlignment & (MaxAlignment - 1)) == 0) {
    return MaxAlignment;
  }
  return std::nullopt;
}

void MasmPrettyPrinter::printSection(std::ostream& os,
                                     const gtirb::Section& Section) {
  if (!isLinkerInfoSection(Section) &&
      !isExceptionDirectorySection(Section) &&
      !isThreadLocalSection(Section)) {
    PrettyPrinterBase::printSection(os, Section);
  }
}

void UasmPrettyPrinter::printHeader(std::ostream& os) {
  if (module.getISA() == gtirb::ISA::X64) {
    os << ".x64\n"
       << "ASSUME FS:NOTHING\n"
       << "\n";
  }
  MasmPrettyPrinter::printHeader(os);
}

void MasmPrettyPrinter::printSectionHeader(std::ostream& os,
                                           const gtirb::Section& section) {
  if (isLinkerInfoSection(section)) {
    printSectionHeaderDirective(os, section);
    printSectionProperties(os, section);
    os << '\n';
    return;
  }
  std::string sectionName = section.getName();
  os << '\n';
  printBar(os);

  printSectionHeaderDirective(os, section);
  printSectionProperties(os, section);
  os << '\n';

  printBar(os);
  os << '\n';
}

void MasmPrettyPrinter::printSectionHeaderDirective(
    std::ostream& Stream, const gtirb::Section& Section) {
  std::string Name = getMasmSectionName(Section);

  if (Name.empty()) {
    gtirb::UUID UUID = Section.getUUID();
    if (!RenamedSections.count(UUID)) {
      size_t N = RenamedSections.size() + 1;
      RenamedSections[UUID] = "unnamed_section_" + std::to_string(N);
    }
    Name = RenamedSections[UUID];
  }

  Stream << Name << ' ' << syntax.section();
}

std::optional<uint64_t>
MasmPrettyPrinter::getAlignment(const gtirb::DataBlock& Block) {
  if (FixedPadding.count(Block.getUUID()) != 0) {
    return std::nullopt;
  }
  std::optional<uint64_t> Align = PrettyPrinterBase::getAlignment(Block);

  // If the Block's Section is ".data" ("_DATA"), which is a predefined
  // segment, follow the segment alignment because the segment properties
  // cannot be changed.
  // NOTE: This is acceptable as long as the data section remains unmodified.
  // However, if blocks within the data section are rearranged after
  // transforms, alignment issues may arise.
  // For instance, a block that requires 32-byte alignment could end up
  // being aligned to only 16-bytes.
  const gtirb::ByteInterval* BI = Block.getByteInterval();
  const gtirb::Section* Section = BI->getSection();
  if (isLinkerInfoSection(*Section)) {
    return std::nullopt;
  }
  if (isThreadLocalSection(*Section)) {
    if (const auto SegmentAlignment = getMasmSegmentAlignment(*Section)) {
      if (Align && *Align <= *SegmentAlignment) {
        return std::nullopt;
      }
    }
  }
  std::string SecName = Section->getName();
  if (SecName == ".data") {
    if (auto SecAddr = Section->getAddress()) {
      if (auto SecAlign = PrettyPrinterBase::getAlignment(*SecAddr)) {
        if (Align > SecAlign) {
          return SecAlign;
      }
    }
  }
}
  return Align;
}

void MasmPrettyPrinter::printSectionProperties(std::ostream& os,
                                               const gtirb::Section& section) {
  // Skip printing section properties for predefined segments.
  std::string Name = getMasmSectionName(section);
  if (Name == "_TEXT" || Name == "_DATA") {
    return;
  }

  const bool LinkerInfo = isLinkerInfoSection(section);
  const bool ExceptionDirectory = isExceptionDirectorySection(section);
  const bool ThreadLocal = isThreadLocalSection(section);
  if (LinkerInfo || ExceptionDirectory || ThreadLocal) {
    if (LinkerInfo) {
      os << " INFO";
    }

    if (const auto Alignment = getMasmSegmentAlignment(section)) {
      switch (*Alignment) {
      case 1:
        os << " BYTE";
        break;
      case 2:
        os << " WORD";
        break;
      case 4:
        os << " DWORD";
        break;
      case 16:
        os << " PARA";
        break;
      case 256:
        os << " PAGE";
        break;
      default:
        os << " ALIGN(" << *Alignment << ")";
        break;
      }
    }

    if (const auto SectionProperties = aux_data::getSectionProperties(section)) {
      const uint64_t Flags = std::get<1>(*SectionProperties);
      if (Flags & IMAGE_SCN_MEM_READ)
        os << " READ";
      if (Flags & IMAGE_SCN_MEM_WRITE)
        os << " WRITE";
      if (Flags & IMAGE_SCN_MEM_EXECUTE)
        os << " EXECUTE";
      if (Flags & IMAGE_SCN_MEM_SHARED)
        os << " SHARED";
      if (Flags & IMAGE_SCN_MEM_NOT_PAGED)
        os << " NOPAGE";
      if (Flags & IMAGE_SCN_MEM_NOT_CACHED)
        os << " NOCACHE";
      if (Flags & IMAGE_SCN_MEM_DISCARDABLE)
        os << " DISCARD";

      if (const auto Alias = getMasmSectionAlias(section)) {
        std::string EscapedAlias = *Alias;
        boost::replace_all(EscapedAlias, "'", "''");
        os << " ALIAS('" << EscapedAlias << "')";
      }

      if (Flags & IMAGE_SCN_CNT_CODE)
        os << " 'CODE'";
      if (Flags & IMAGE_SCN_CNT_INITIALIZED_DATA)
        os << " 'DATA'";
    }
    return;
  }

  if (const auto SectionProperties = aux_data::getSectionProperties(section)) {
    uint64_t Flags = std::get<1>(*SectionProperties);

    if (Flags & IMAGE_SCN_MEM_READ)
      os << " READ";
    if (Flags & IMAGE_SCN_MEM_WRITE)
      os << " WRITE";
    if (Flags & IMAGE_SCN_MEM_EXECUTE)
      os << " EXECUTE";
    if (Flags & IMAGE_SCN_MEM_SHARED)
      os << " SHARED";
    if (Flags & IMAGE_SCN_MEM_NOT_PAGED)
      os << " NOPAGE";
    if (Flags & IMAGE_SCN_MEM_NOT_CACHED)
      os << " NOCACHE";
    if (Flags & IMAGE_SCN_MEM_DISCARDABLE)
      os << " DISCARD";
    if (Flags & IMAGE_SCN_CNT_CODE)
      os << " 'CODE'";
    if (Flags & IMAGE_SCN_CNT_INITIALIZED_DATA)
      os << " 'DATA'";
  }

  // If any alignment is required in this section (e.g., the Intel
  // instruction `MOVAPS` requires aligned memory access),
  // it must correspond to the SEGMENT ALIGN value.
  // For any alignment larger than this, the ALIGN property must be updated
  // accordingly.
  // Determine the maximum required alignment and set it as the ALIGN value.
  uint64_t MaxAlignment = 0;
  for (const auto& Block : section.blocks()) {
    if (const auto* DB = gtirb::dyn_cast<gtirb::DataBlock>(&Block)) {
      if (auto Align = getAlignment(*DB)) {
        if (Align > MaxAlignment) {
          MaxAlignment = *Align;
        }
      }
    }
  }
  // ALIGN must be a power of 2 from 1 to 8192.
  auto isValid = [](uint64_t n) {
    return n > 0 && n <= 8192 && (n & (n - 1)) == 0;
  };
  if (isValid(MaxAlignment)) {
    // Get the section ALIGN value based on the section address.
    // If it is less than MaxAlignment, explicitly add ALIGN property.
    if (auto SecAddr = section.getAddress()) {
      if (auto SecAlign = PrettyPrinterBase::getAlignment(*SecAddr)) {
        if (MaxAlignment > SecAlign) {
          os << " ALIGN(" << MaxAlignment << ")";
        }
      }
    }
  }
};

void MasmPrettyPrinter::printSectionFooter(
    std::ostream& Stream, const gtirb::Section& Section) {
  if (isLinkerInfoSection(Section)) {
    printSectionFooterDirective(Stream, Section);
    return;
  }
  PrettyPrinterBase::printSectionFooter(Stream, Section);
}

void MasmPrettyPrinter::printSectionFooterDirective(
    std::ostream& Stream, const gtirb::Section& Section) {
  std::string Name = getMasmSectionName(Section);
  if (RenamedSections.count(Section.getUUID())) {
    Name = RenamedSections[Section.getUUID()];
  }
  Stream << Name << ' ' << masmSyntax.ends() << '\n';
}

void MasmPrettyPrinter::fixupInstruction(const gtirb::CodeBlock& block,
                                          cs_insn& inst) {
  PrettyPrinterBase::fixupInstruction(block, inst);

  cs_x86& Detail = inst.detail->x86;

  // Change GAS-specific MOVABS opcode to equivalent MOV opcode.
  if (inst.id == X86_INS_MOVABS) {
    std::string_view mnemonic(inst.mnemonic);
    if (mnemonic.size() > 3) {
      inst.mnemonic[3] = '\0';
    }
  }

  // These instructions have an implicit XMM0 argument that MASM requires to
  // be written explicitly.
  if (inst.id == X86_INS_PBLENDVB || inst.id == X86_INS_BLENDVPS ||
      inst.id == X86_INS_SHA256RNDS2) {
    if (Detail.op_count == 2) {
      Detail.op_count = 3;
      cs_x86_op& Op = Detail.operands[2];
      Op.type = X86_OP_REG;
      Op.reg = X86_REG_XMM0;
    }
  }

  // NOTE: Capstone does not have X86_INS_FADDP.
  // To distinguish FADDP from FADD, use the opcode byte.
  auto isFADDP = [](cs_insn& ins) -> bool {
    if (ins.id == X86_INS_FADD) {
      assert(ins.size > 1);
      return (ins.bytes[0] == 0xDE);
    }
    return false;
  };

  // TODO: These next two fixups of one-operand floating-point instructions need
  // much more consideration.

  //  Floating point one-operand operations with an implicit FIRST operand.
  //   e.g  fadd st(1)  needs to be  fadd st(0),st(1)
  switch (inst.id) {
  case X86_INS_FADD:
  case X86_INS_FDIV:
  case X86_INS_FDIVR:
  case X86_INS_FSUB:
  case X86_INS_FSUBR:
  case X86_INS_FMUL:
    if (Detail.op_count == 1) {
      if (isFADDP(inst))
        break;

      cs_x86_op& Op = Detail.operands[0];
      if (Op.type == X86_OP_REG) {
        Detail.operands[1] = Detail.operands[0];
        Detail.operands[0].reg = X86_REG_ST0;
        Detail.op_count = 2;
      }
    }
  }

  // Floating point one-operand operations with an implicit SECOND operand.
  //   e.g  faddp st(2)  needs to be  faddp st(2),st(0)
  switch (inst.id) {
  case X86_INS_FADD: // FADDP
  case X86_INS_FMULP:
  case X86_INS_FDIVP:
  case X86_INS_FSUBP:
  case X86_INS_FSUBRP:
  case X86_INS_FDIVRP:
    if (Detail.op_count == 1) {
      if (inst.id == X86_INS_FADD && !isFADDP(inst))
        break;

      cs_x86_op& Op = Detail.operands[0];
      if (Op.type == X86_OP_REG) {
        Detail.operands[1] = Detail.operands[0];
        Detail.operands[1].reg = X86_REG_ST0;
        Detail.op_count = 2;
      }
    }
  }

  //  FUCOMPI has an implicit first operand and a different mnemonic.
  //   e.g. fucompi ST(1)  should be  fucomip ST(0),ST(1)
  if (inst.id == X86_INS_FUCOMPI || inst.id == X86_INS_FUCOMI)
    if (Detail.op_count == 1) {
      cs_x86_op& Op = Detail.operands[0];
      if (Op.type == X86_OP_REG && Op.reg == X86_REG_ST1) {
        Detail.operands[1] = Detail.operands[0];
        Detail.operands[0].reg = X86_REG_ST0;
        Detail.op_count = 2;
        inst.mnemonic[5] = 'i';
        inst.mnemonic[6] = 'p';
      }
    }

  // Omit implicit operands for scan string instructions.
  switch (inst.id) {
  case X86_INS_SCASB:
  case X86_INS_SCASW:
  case X86_INS_SCASD:
    Detail.op_count = 0;
  }

  // The k1 register from AVX512 instructions is frequently set to NULL.
  if (inst.id == X86_INS_KMOVB) {
    cs_x86_op& Op = Detail.operands[0];
    if (Op.type == X86_OP_REG && Op.reg == X86_REG_INVALID) {
      Op.reg = X86_REG_K1;
    }
  }

  if (inst.id == X86_INS_VCVTTPS2UQQ || inst.id == X86_INS_VCVTTPS2QQ) {
    if (Detail.op_count > 1) {
      cs_x86_op& Op = Detail.operands[1];
      if (Op.type == X86_OP_REG && Op.reg == X86_REG_INVALID) {
        Op.reg = X86_REG_K1;
      }
    }
  }

  // Change ATT-specific mnemonics PUSHAL/POPAL.
  if (inst.id == X86_INS_PUSHAL) {
    strcpy(inst.mnemonic, "pushad");
  }
  if (inst.id == X86_INS_POPAL) {
    strcpy(inst.mnemonic, "popad");
  }

  // Omit implicit LODS operands.
  switch (inst.id) {
  case X86_INS_LODSB:
  case X86_INS_LODSW:
  case X86_INS_LODSD:
  case X86_INS_LODSQ:
    Detail.op_count = 0;
  }

  // BOUND does not have a 64-bit mode.
  if (inst.id == X86_INS_BOUND && Detail.op_count == 2 &&
      Detail.operands[1].size == 8) {
    Detail.operands[1].size = 4;
  }

  // BNDSTX and BNDLDX do not have 128-bit registers.
  if (inst.id == X86_INS_BNDSTX || inst.id == X86_INS_BNDLDX) {
    for (int i = 0; i < Detail.op_count; i++) {
      if (Detail.operands[i].size == 16) {
        Detail.operands[i].size = 4;
      }
    }
  }

  // Remove REPZ from REPZ RET because Masm fails with
  // "error A2044:invalid character in file"
  if (inst.id == X86_INS_RET && Detail.prefix[0] == X86_PREFIX_REPE) {
    Detail.prefix[0] = 0;
    strcpy(inst.mnemonic, "ret");
  }

  x86FixupInstruction(inst);
}

void MasmPrettyPrinter::printInstruction(
    std::ostream& os, const gtirb::CodeBlock& block, const cs_insn& inst,
    const gtirb::Offset& offset) {
  printPCRelativeAliasesAtOffset(
      os, block.getByteInterval(), block.getOffset() + offset.Displacement,
      gtirb::Addr(inst.address));
  const auto Inline = InlineCodeSymbols.find(block.getUUID());
  const bool BeginInline = Inline != InlineCodeSymbols.end() &&
                           block.getAddress() &&
                           inst.address ==
                               static_cast<uint64_t>(*block.getAddress());
  if (BeginInline) {
    if (ActiveInlineCodeSymbol)
      throw std::runtime_error("nested MASM inline-code symbol");
    ActiveInlineCodeSymbol = Inline->second;
    ActiveInlineCodeSymbolPrinted = false;
  }
  auto FinishInline = [&] {
    if (!BeginInline) return;
    if (!ActiveInlineCodeSymbolPrinted)
      throw std::runtime_error("MASM inline-code symbol emitted no instruction");
    ActiveInlineCodeSymbol = nullptr;
  };
  // In 64-bit mode, repeated DS override bytes (3E) are semantically
  // redundant. Capstone collapses all of them into one implicit DS memory
  // segment, so printing the decoded instruction directly loses bytes. Keep
  // layout and MASM semantics by rendering each leading 3E as a one-byte NOP,
  // followed by the same decoded instruction without the redundant segment.
  const auto Marker = RedundantPrefixNops.find(inst.address);
  if (Marker == RedundantPrefixNops.end()) {
    PrettyPrinterBase::printInstruction(os, block, inst, offset);
    FinishInline();
    return;
  }
  const size_t PrefixCount = Marker->second;
  const uint8_t PrefixByte = inst.bytes[0];
  if (module.getISA() != gtirb::ISA::X64 || PrefixCount == 0 ||
      PrefixCount >= inst.size || !inst.detail ||
      (PrefixByte != 0x3e && PrefixByte != 0x36) ||
      !std::all_of(inst.bytes, inst.bytes + PrefixCount,
                   [PrefixByte](uint8_t Byte) {
                     return Byte == PrefixByte;
                   }) ||
      inst.bytes[PrefixCount] == PrefixByte)
    throw std::runtime_error(
        "masmRedundantPrefixNops marker does not exactly cover leading x64 DS prefixes");

  cs_insn PrefixNops{};
  PrefixNops.id = X86_INS_NOP;
  PrefixNops.address = inst.address;
  PrefixNops.size = static_cast<uint16_t>(PrefixCount);
  PrettyPrinterBase::printInstruction(os, block, PrefixNops, offset);

  cs_insn Adjusted = inst;
  cs_detail AdjustedDetail = *inst.detail;
  Adjusted.detail = &AdjustedDetail;
  Adjusted.address += PrefixCount;
  Adjusted.size = static_cast<uint16_t>(Adjusted.size - PrefixCount);
  std::copy_n(inst.bytes + PrefixCount, Adjusted.size, Adjusted.bytes);
  std::fill(Adjusted.bytes + Adjusted.size,
            Adjusted.bytes + sizeof(Adjusted.bytes), 0);
  AdjustedDetail.x86.prefix[1] = 0;
  auto& Encoding = AdjustedDetail.x86.encoding;
  if (Encoding.disp_offset) {
    if (Encoding.disp_offset < PrefixCount)
      throw std::runtime_error(
          "redundant-prefix marker exceeds displacement offset");
    Encoding.disp_offset =
        static_cast<uint8_t>(Encoding.disp_offset - PrefixCount);
  }
  if (Encoding.imm_offset) {
    if (Encoding.imm_offset < PrefixCount)
      throw std::runtime_error(
          "redundant-prefix marker exceeds immediate offset");
    Encoding.imm_offset =
        static_cast<uint8_t>(Encoding.imm_offset - PrefixCount);
  }
  for (uint8_t Index = 0; Index < AdjustedDetail.x86.op_count; ++Index) {
    auto& Operand = AdjustedDetail.x86.operands[Index];
    const bool MatchingSegment =
        (PrefixByte == 0x3e && Operand.mem.segment == X86_REG_DS) ||
        (PrefixByte == 0x36 && Operand.mem.segment == X86_REG_SS);
    if (Operand.type == X86_OP_MEM && MatchingSegment)
      Operand.mem.segment = X86_REG_INVALID;
  }
  const gtirb::Offset AdjustedOffset(offset.ElementId,
                                     offset.Displacement + PrefixCount);
  PrettyPrinterBase::printInstruction(os, block, Adjusted, AdjustedOffset);
  FinishInline();
}

std::optional<std::string>
MasmPrettyPrinter::getForwardedSymbolName(const gtirb::Symbol* symbol) const {
  if (std::optional<std::string> Name =
          PrettyPrinterBase::getForwardedSymbolName(symbol)) {
    return *Name;
  }
  return std::nullopt;
}

std::string MasmPrettyPrinter::getRegisterName(unsigned int Reg) const {
  // Uppercase `k1' causes a syntax error with MASM. Yes, really.
  if (Reg == X86_REG_K1) {
    return "k1";
  }
  return PrettyPrinterBase::getRegisterName(Reg);
}

void MasmPrettyPrinter::printSymbolDefinition(std::ostream& Stream,
                                              const gtirb::Symbol& Symbol) {
  if (PCEquates.count(Symbol.getUUID()) != 0) {
    Stream << getSymbolName(Symbol) << " = " << syntax.programCounter() << '\n';
    return;
  }
  if (const auto Found = PCRelativeAliasesByAnchor.find(Symbol.getUUID());
      Found != PCRelativeAliasesByAnchor.end() && Symbol.getAddress()) {
    for (const auto* Alias : Found->second) {
      Stream << getSymbolName(*Alias) << " = " << syntax.programCounter();
      if (*Alias->getAddress() > *Symbol.getAddress()) {
        Stream << " + " << (*Alias->getAddress() - *Symbol.getAddress());
      } else if (*Alias->getAddress() < *Symbol.getAddress()) {
        Stream << " - " << (*Symbol.getAddress() - *Alias->getAddress());
      }
      Stream << '\n';
    }
  }
  if (PCRelativeAliases.count(Symbol.getUUID()) != 0) {
    return;
  }
  if (AddressAliases.count(Symbol.getUUID()) != 0) {
    return;
  }
  if (InlineCodeSymbolUUIDs.count(Symbol.getUUID()) != 0)
    return;
  if (InlineDataSymbolUUIDs.count(Symbol.getUUID()) != 0)
    return;
  std::string Name = getSymbolName(Symbol);
  // In MASM procedures can be exported by declaring "PROC EXPORT"
  // Non-procedures (data) need to be declared "PUBLIC" AND
  // be specified in the .def file.
  bool Exported = Exports.count(Symbol.getUUID()) > 0;
  if (const auto* DataBlock = Symbol.getReferent<gtirb::DataBlock>()) {
    if (Exported) {
      Stream << syntax.global() << ' ' << Name << '\n';
    }
    const std::string LowerName = ascii_str_tolower(Name);
    const bool AddressGenerated =
        LowerName.rfind("$l_", 0) == 0 || LowerName.rfind(".l_", 0) == 0 ||
        LowerName.rfind("pd_", 0) == 0 || LowerName.rfind("fun_", 0) == 0 ||
        LowerName.rfind("l_", 0) == 0;
    const bool StartsWithSymbolicExpression =
        DataBlock->getByteInterval()->getSymbolicExpression(
            DataBlock->getOffset()) != nullptr;
    uint64_t TypedLabelWidth = 0;
    if (DataTypes) {
      const gtirb::Offset Key(DataBlock->getByteInterval()->getUUID(),
                              DataBlock->getOffset());
      if (const auto Found = DataTypes->find(Key); Found != DataTypes->end()) {
        TypedLabelWidth = Found->second;
      }
    }
    if (ByteLabels.count(Symbol.getUUID()) != 0) {
      if (Symbol.getAtEnd())
        throw std::runtime_error("masmByteLabels marker names an at-end symbol");
      Stream << Name << " LABEL BYTE\n";
    } else if (!Symbol.getAtEnd() && AddressGenerated &&
        StartsWithSymbolicExpression &&
        (TypedLabelWidth == 2 || TypedLabelWidth == 4 ||
         TypedLabelWidth == 8)) {
      Stream << Name << " LABEL ";
      if (TypedLabelWidth == 2)
        Stream << syntax.wordData();
      else if (TypedLabelWidth == 4)
        Stream << syntax.longData();
      else
        Stream << syntax.quadData();
      Stream << '\n';
    } else if (!Symbol.getAtEnd() && !AddressGenerated &&
        !StartsWithSymbolicExpression) {
      Stream << Name << " LABEL BYTE\n";
    } else if (Symbol.getAtEnd()) {
      Stream << Name << (LowerName.rfind("pd_", 0) == 0 ? "::\n" : ":\n");
    } else {
      Stream << Name << ' ';
    }
  } else {
    const gtirb::CodeBlock* Block = Symbol.getReferent<gtirb::CodeBlock>();
    bool SafeSeh = aux_data::getPeSafeExceptionHandlers(module).count(
                       Block->getUUID()) > 0;
    bool FunctionSymbol = FunctionSymbols.count(&Symbol) > 0;
    if (FunctionSymbol) {
      Stream << Name << ' ' << masmSyntax.proc();
      if (Exported) {
        Stream << " EXPORT";
      }
      Stream << "\n";
      if (SafeSeh) {
        Stream << ".SAFESEH " << Name << "\n";
      }
    } else {
      if (Exported) {
        Stream << syntax.global() << ' ' << Name << '\n';
      }
      // double colon makes labels available outside procedures
      Stream << Name << "::\n";
    }
  }
}

void MasmPrettyPrinter::printFunctionEnd(std::ostream& OS,
                                         const gtirb::Symbol& FunctionSymbol) {
  OS << getSymbolName(FunctionSymbol) << ' ' << masmSyntax.endp() << '\n';
}

void MasmPrettyPrinter::printSymbolDefinitionRelativeToPC(
    std::ostream& os, const gtirb::Symbol& symbol, gtirb::Addr pc) {
  if (PCRelativeAliases.count(symbol.getUUID()) != 0) {
    return;
  }
  auto symAddr = *symbol.getAddress();

  os << getSymbolName(symbol) << " = " << syntax.programCounter();
  if (symAddr > pc) {
    os << " + " << (symAddr - pc);
  } else if (symAddr < pc) {
    os << " - " << (pc - symAddr);
  }
  os << "\n";
}

void MasmPrettyPrinter::printIntegralSymbol(std::ostream& os,
                                            const gtirb::Symbol& symbol) {
  if (*symbol.getAddress() == gtirb::Addr(0)) {
    return;
  }
  os << getSymbolName(symbol) << " = " << std::hex
     << static_cast<uint64_t>(*symbol.getAddress()) << "H\n";
}

void MasmPrettyPrinter::printIntegralSymbols(std::ostream& Os) {
  PrettyPrinterBase::printIntegralSymbols(Os);
  for (const auto& [Alias, Canonical] : OrderedAddressAliases) {
    Os << getSymbolName(*Alias) << " = " << getSymbolName(*Canonical) << '\n';
  }
}

void MasmPrettyPrinter::printOpRegdirect(std::ostream& os, const cs_insn& inst,
                                         uint64_t index) {
  const cs_x86_op& op = inst.detail->x86.operands[index];
  assert(op.type == X86_OP_REG &&
         "printOpRegdirect called without a register operand");
  os << getRegisterName(op.reg);
}

void MasmPrettyPrinter::printOpImmediate(
    std::ostream& os, const gtirb::SymbolicExpression* symbolic,
    const cs_insn& inst, uint64_t index) {
  cs_x86& detail = inst.detail->x86;
  const cs_x86_op& op = detail.operands[index];

  assert(op.type == X86_OP_IMM &&
         "printOpImmediate called without an immediate operand");

  bool is_call = cs_insn_group(this->csHandle, &inst, CS_GRP_CALL);
  bool is_jump = cs_insn_group(this->csHandle, &inst, CS_GRP_JUMP);

  if (is_jump) {
    if (const auto Marker = PCRelativeBranches.find(inst.address);
        Marker != PCRelativeBranches.end()) {
      const uint64_t Width = Marker->second;
      const bool IsShort = Width == 1 && inst.size == 2 &&
                           inst.bytes[0] == 0x75;
      const bool IsNear = Width == 4 && inst.size == 6 &&
                          inst.bytes[0] == 0x0f && inst.bytes[1] == 0x85;
      if ((IsShort || IsNear) && std::string_view(inst.mnemonic) == "jne") {
        os << (IsShort ? "SHORT " : "NEAR PTR ") << '$';
        const int64_t Delta = static_cast<int64_t>(op.imm) -
                              static_cast<int64_t>(inst.address);
        if (Delta >= 0) os << '+';
        os << Delta;
        return;
      }
    }
  }

  if (const gtirb::SymAddrConst* s = this->getSymbolicImmediate(symbolic)) {
    // The operand is symbolic.
    gtirb::Symbol& sym = *(s->Sym);

    if (!is_call && !is_jump && !shouldSkip(policy, sym)) {

      // MASM variables are given a 64-bit type for PE32+, which results in an
      // error when the symbol is written to a 32-bit register.
      bool omit = false;
      if (module.getISA() == gtirb::ISA::X64) {
        if (auto addr = sym.getAddress(); addr && !sym.hasReferent()) {
          // Integral symbol ...
          for (int i = 0; i < detail.op_count; i++) {
            if (detail.operands[i].size == 4 &&
                detail.operands[i].access == CS_AC_WRITE) {
              // written to a 32-bit operand.
              omit = true;
              break;
            }
          }
        }
      }

      if (!omit) {
        os << masmSyntax.offset() << ' ';
      }
    }

    printSymbolicExpression(os, s, !is_call && !is_jump);
  } else {
    // The operand is just a number.
    os << op.imm;
  }
}

void MasmPrettyPrinter::printOpIndirect(
    std::ostream& os, const gtirb::SymbolicExpression* symbolic,
    const cs_insn& inst, uint64_t index) {
  const cs_x86& detail = inst.detail->x86;
  const cs_x86_op& op = detail.operands[index];
  assert(op.type == X86_OP_MEM &&
         "printOpIndirect called without a memory operand");
  bool first = true;
  uint64_t size = op.size;

  // Indirect references to imported symbols should refer to the IAT entry,
  // i.e.
  // "__imp_foo"
  if (const auto* s = std::get_if<gtirb::SymAddrConst>(symbolic)) {
    std::optional<std::string> forwardedName = getForwardedSymbolName(s->Sym);
    if (forwardedName) {
      // If this references code, then it is (and should continue to) reference
      // the jmp thunk of the import which will have the unprefixed "foo" symbol
      // on it. If this references data, then it is (and should continue to)
      // reference the relocation address (IAT entry) name "__imp_foo"
      if (s->Sym->getReferent<gtirb::CodeBlock>())
        os << *forwardedName;
      else {
        if (std::optional<std::string> Size = syntax.getSizeName(size * 8)) {
          os << *Size << " PTR ";
        }
        os << "__imp_" << *forwardedName;
      }

      return;
    }
  }

  //////////////////////////////////////////////////////////////////////////////
  // Capstone incorrectly gives memory operands XMMWORD size.
  if (inst.id == X86_INS_COMISD || inst.id == X86_INS_VCOMISD) {
    size = 8;
  }
  if (inst.id == X86_INS_COMISS) {
    size = 4;
  }
  //////////////////////////////////////////////////////////////////////////////

  if (std::optional<std::string> sizeName = syntax.getSizeName(size * 8))
    os << *sizeName << " PTR ";

  if (op.mem.segment != X86_REG_INVALID)
    os << getRegisterName(op.mem.segment) << ':';

  // MASM (x86) requires explicit DS: segment prefix for absolute, integral
  // addresses, otherwise the operand will be assembled as an immediate value
  // regardless of indirect brackets.
  //
  // Note that this includes named symbols with assigned integral values,
  // e.g.  mov EAX,DWORD PTR DS:[KUSER_SHARED_DATA+620]
  //       ...
  //       KUSER_SHARED_DATA = 7ffe0000H
  if (module.getISA() == gtirb::ISA::IA32 &&
      op.mem.segment == X86_REG_INVALID && op.mem.base == X86_REG_INVALID &&
      (op.mem.index == X86_REG_INVALID || op.mem.index == X86_REG_RIZ ||
       op.mem.index == X86_REG_EIZ)) {
    if (!symbolic) {
      os << "DS:";
    } else if (const auto* Expr = std::get_if<gtirb::SymAddrConst>(symbolic)) {
      gtirb::Symbol* Sym = Expr->Sym;
      if (Sym && Sym->getAddress() && !Sym->hasReferent()) {
        os << "DS:";
      }
    }
  }

  os << '[';

  if (op.mem.base != X86_REG_INVALID && op.mem.base != X86_REG_RIP) {
    first = false;
    os << getRegisterName(op.mem.base);
  }

  // RIZ/EIZ are pseudo-registers representing "no index" in the SIB byte.
  // They are not real registers and cannot be assembled, so skip them.
  if (op.mem.index != X86_REG_INVALID && op.mem.index != X86_REG_RIZ &&
      op.mem.index != X86_REG_EIZ) {
    if (!first)
      os << '+';
    first = false;
    os << getRegisterName(op.mem.index) << '*' << std::to_string(op.mem.scale);
  }

  if (const auto* s = std::get_if<gtirb::SymAddrConst>(symbolic)) {
    if (!first)
      os << '+';

    printSymbolicExpression(os, s, false);
  } else if (const auto* rel = std::get_if<gtirb::SymAddrAddr>(symbolic)) {
    if (std::optional<gtirb::Addr> Addr = rel->Sym1->getAddress(); Addr) {
      os << "+(" << masmSyntax.imagerel() << ' ' << getSymbolName(*rel->Sym1)
         << ")";
      printAddend(os, rel->Offset, false);
    }
  } else {
    printAddend(os, op.mem.disp, first);
  }
  os << ']';
}

void MasmPrettyPrinter::printSymbolicExpression(
    std::ostream& os, const gtirb::SymAddrConst* sexpr, bool IsNotBranch) {
  PrettyPrinterBase::printSymbolicExpression(os, sexpr, IsNotBranch);
}

void MasmPrettyPrinter::printSymbolicExpression(std::ostream& os,
                                                const gtirb::SymAddrAddr* sexpr,
                                                bool IsNotBranch) {
  if (IsNotBranch && sexpr->Sym2 == ImageBase) {
    os << masmSyntax.imagerel() << ' ';
    printSymbolReference(os, sexpr->Sym1);
    if (PrintImageRelativeAddend) {
      printAddend(os, sexpr->Offset, false);
    }
    return;
  }

  PrettyPrinterBase::printSymbolicExpression(os, sexpr, IsNotBranch);
}

void MasmPrettyPrinter::printSymbolicData(
    std::ostream& os,
    const gtirb::ByteInterval::ConstSymbolicExpressionElement& SEE,
    uint64_t Size, std::optional<std::string> Type) {
  const gtirb::Offset Key(SEE.getByteInterval()->getUUID(),SEE.getOffset());
  const bool PreviousPrintImageRelativeAddend = PrintImageRelativeAddend;
  PrintImageRelativeAddend = ImageRelativeAddendOffsets &&
      ImageRelativeAddendOffsets->count(Key) != 0;
  PrettyPrinterBase::printSymbolicData(os,SEE,Size,std::move(Type));
  PrintImageRelativeAddend = PreviousPrintImageRelativeAddend;
}

void MasmPrettyPrinter::printByte(std::ostream& os, std::byte byte) {
  // Byte constants must start with a number for the MASM assembler.
  os << syntax.byteData() << " 0" << std::hex << std::setfill('0')
     << std::setw(2) << static_cast<uint32_t>(byte) << 'H' << std::dec;
}

void MasmPrettyPrinter::printEA(std::ostream& os, gtirb::Addr ea) {
  if (ActiveInlineCodeSymbol && !ActiveInlineCodeSymbolPrinted &&
      ActiveInlineCodeSymbol->getAddress() &&
      *ActiveInlineCodeSymbol->getAddress() == ea) {
    const std::string Name = getSymbolName(*ActiveInlineCodeSymbol);
    os << Name
       << (ascii_str_tolower(Name).rfind("pd_", 0) == 0 ? ":: " : " ");
    ActiveInlineCodeSymbolPrinted = true;
    return;
  }
  if (ActiveInlineDataSymbol && !ActiveInlineDataSymbolPrinted &&
      ActiveInlineDataSymbol->getAddress() &&
      *ActiveInlineDataSymbol->getAddress() == ea) {
    os << getSymbolName(*ActiveInlineDataSymbol) << ' ';
    ActiveInlineDataSymbolPrinted = true;
    return;
  }
  PrettyPrinterBase::printEA(os, ea);
}

void MasmPrettyPrinter::printPCRelativeAliasesAtOffset(
    std::ostream& os, const gtirb::ByteInterval* Interval,
    uint64_t Displacement, gtirb::Addr EA) {
  const auto IntervalAliases = PCRelativeAliasesByOffset.find(Interval);
  if (IntervalAliases == PCRelativeAliasesByOffset.end())
    return;
  const auto Aliases = IntervalAliases->second.find(Displacement);
  if (Aliases == IntervalAliases->second.end())
    return;
  for (const auto* Alias : Aliases->second) {
    if (!PrintedPCRelativeAliases.insert(Alias->getUUID()).second)
      continue;
    os << getSymbolName(*Alias) << " = " << syntax.programCounter();
    if (*Alias->getAddress() > EA)
      os << " + " << (*Alias->getAddress() - EA);
    else if (*Alias->getAddress() < EA)
      os << " - " << (EA - *Alias->getAddress());
    os << '\n';
  }
}

void MasmPrettyPrinter::printBlock(std::ostream& os,
                                   const gtirb::DataBlock& Block) {
  if (const auto Nops = FixedNops.find(Block.getUUID());
      Nops != FixedNops.end())
    for (uint64_t Index = 0; Index < Nops->second; ++Index)
      os << syntax.tab() << syntax.nop() << '\n';
  if (const auto Padding = FixedPadding.find(Block.getUUID());
      Padding != FixedPadding.end() && Padding->second != 0) {
    os << syntax.tab() << "DB " << Padding->second << " DUP(0)\n";
  }
  const auto Inline = InlineDataSymbols.find(Block.getUUID());
  if (Inline == InlineDataSymbols.end()) {
    PrettyPrinterBase::printBlock(os, Block);
    return;
  }
  if (ActiveInlineDataSymbol)
    throw std::runtime_error("nested MASM inline-data symbol");
  ActiveInlineDataSymbol = Inline->second;
  ActiveInlineDataSymbolPrinted = false;
  PrettyPrinterBase::printBlock(os, Block);
  if (!ActiveInlineDataSymbolPrinted)
    throw std::runtime_error("MASM inline-data symbol emitted no data line");
  ActiveInlineDataSymbol = nullptr;
}

void MasmPrettyPrinter::printBlock(std::ostream& os,
                                   const gtirb::CodeBlock& Block) {
  if (const auto Nops = FixedNops.find(Block.getUUID());
      Nops != FixedNops.end())
    for (uint64_t Index = 0; Index < Nops->second; ++Index)
      os << syntax.tab() << syntax.nop() << '\n';
  PrettyPrinterBase::printBlock(os, Block);
}

void MasmPrettyPrinter::printZeroDataBlock(std::ostream& os,
                                           const gtirb::DataBlock& dataObject,
                                           uint64_t offset) {
  const gtirb::Offset Key(dataObject.getByteInterval()->getUUID(),
                          dataObject.getOffset() + offset);
  if (ExplicitByteBlocks && ExplicitByteBlocks->count(Key) != 0) {
    for (uint64_t I = offset; I < dataObject.getSize(); ++I) {
      os << syntax.tab();
      printByte(os, std::byte{0});
      os << '\n';
    }
    return;
  }
  os << syntax.tab();
  os << "DB " << (dataObject.getSize() - offset) << " DUP(0)" << '\n';
}

void MasmPrettyPrinter::printBlockContents(
    std::ostream& os, const gtirb::DataBlock& DataObject, uint64_t Offset) {
  if (Offset >= DataObject.getSize()) {
    return;
  }
  const gtirb::Offset Key(DataObject.getByteInterval()->getUUID(),
                          DataObject.getOffset() + Offset);
  const auto* Section = DataObject.getByteInterval()->getSection();
  if (Section && isExceptionDirectorySection(*Section) &&
      printExceptionDirectoryBlockContents(os, DataObject, Offset)) {
    return;
  }

  if (!Section || !isLinkerInfoSection(*Section) ||
      Offset >= DataObject.getSize()) {
    if (const auto GroupInterval =
            DataGroups.find(DataObject.getByteInterval());
        GroupInterval != DataGroups.end()) {
      if (const auto Found = GroupInterval->second.find(
              DataObject.getOffset() + Offset);
          Found != GroupInterval->second.end()) {
        const auto [Width, Count, EncodedStyle] = Found->second;
        constexpr uint64_t PCRelativeMarker = uint64_t{1} << 63;
        const uint64_t Style = EncodedStyle & ~PCRelativeMarker;
        if ((EncodedStyle & PCRelativeMarker) != 0) {
          const auto IntervalAliases =
              PCRelativeAliasesByOffset.find(DataObject.getByteInterval());
          if (IntervalAliases != PCRelativeAliasesByOffset.end()) {
            const auto Aliases = IntervalAliases->second.find(
                DataObject.getOffset() + Offset);
            if (Aliases != IntervalAliases->second.end()) {
              const gtirb::Addr EA = *DataObject.getAddress() + Offset;
              for (const auto* Alias : Aliases->second) {
                if (!PrintedPCRelativeAliases.insert(Alias->getUUID()).second)
                  continue;
                os << getSymbolName(*Alias) << " = "
                   << syntax.programCounter();
                if (*Alias->getAddress() > EA)
                  os << " + " << (*Alias->getAddress() - EA);
                else if (*Alias->getAddress() < EA)
                  os << " - " << (EA - *Alias->getAddress());
                os << '\n';
              }
            }
          }
        }
        const uint64_t Remaining = DataObject.getSize() - Offset;
        if ((Width == 1 || Width == 2 || Width == 4 || Width == 8) &&
            Count >= 1 && (Count > 1 || Style == 1 || Style == 3) &&
            Count <= Remaining / Width) {
          const uint64_t Total = Width * Count;
          bool HasSymbolicExpression = false;
          for (uint64_t I = 0; I < Total; ++I) {
            HasSymbolicExpression |=
                DataObject.getByteInterval()->getSymbolicExpression(
                    DataObject.getOffset() + Offset + I) != nullptr;
          }
          if (!HasSymbolicExpression) {
            const auto Bytes = DataObject.bytes<uint8_t>();
            auto ValueAt = [&](uint64_t Index) {
              uint64_t Value = 0;
              for (uint64_t I = 0; I < Width; ++I) {
                Value |= static_cast<uint64_t>(
                             *(Bytes.begin() + Offset + Index * Width + I))
                         << (I * 8);
              }
              return Value;
            };
            bool ValidRepeat = Style != 1 || Width != 1;
            if (Style == 1 && Width == 1) {
              ValidRepeat = true;
              const uint64_t Value = ValueAt(0);
              for (uint64_t I = 1; I < Count; ++I)
                ValidRepeat &= ValueAt(I) == Value;
            }
            if (Style == 3 && Width == 1) {
              for (uint64_t I = 0; I < Count; ++I) {
                const gtirb::Addr EA =
                    *DataObject.getAddress() + Offset + I;
                std::stringstream DataLine;
                printEA(DataLine, EA);
                printByte(DataLine,
                          static_cast<std::byte>(ValueAt(I)));
                printCommentableLine(DataLine, os, EA);
                os << '\n';
              }
              if (Offset + Total < DataObject.getSize())
                printBlockContents(os, DataObject, Offset + Total);
              return;
            }
            if (ValidRepeat) {
              const gtirb::Addr EA = *DataObject.getAddress() + Offset;
              std::stringstream DataLine;
              printEA(DataLine, EA);
              if (Style == 2 && Width == 1) {
                DataLine << syntax.byteData() << " '";
                for (uint64_t I = 0; I < Count; ++I) {
                  const char Character = static_cast<char>(ValueAt(I));
                  DataLine << Character;
                  if (Character == '\'') DataLine << '\'';
                }
                DataLine << '\'';
              } else if (Style == 1 && Width == 1) {
                DataLine << "DB " << Count << " DUP(";
                if (ValueAt(0) == 0)
                  DataLine << '0';
                else
                  DataLine << "0" << std::hex << std::setfill('0')
                           << std::setw(2) << ValueAt(0) << 'H' << std::dec;
                DataLine << ')';
              } else {
                if (Width == 1)
                  DataLine << (ActiveInlineDataSymbol &&
                                       InlineDBSymbolUUIDs.count(
                                           ActiveInlineDataSymbol->getUUID())
                                   ? "DB"
                                   : syntax.byteData());
                else if (Width == 2)
                  DataLine << syntax.wordData();
                else if (Width == 4)
                  DataLine << syntax.longData();
                else
                  DataLine << syntax.quadData();
                for (uint64_t I = 0; I < Count; ++I) {
                  DataLine << (I == 0 ? " 0" : ", 0") << std::hex;
                  if (Width == 1)
                    DataLine << std::setfill('0') << std::setw(2);
                  DataLine << ValueAt(I) << 'H' << std::dec;
                }
              }
              printCommentableLine(DataLine, os, EA);
              os << '\n';
              if (Offset + Total < DataObject.getSize())
                printBlockContents(os, DataObject, Offset + Total);
              return;
            }
          }
        }
      }
      const uint64_t CurrentDisplacement =
          DataObject.getOffset() + Offset;
      const uint64_t EndDisplacement =
          DataObject.getOffset() + DataObject.getSize();
      const bool HasGroupAfter = std::any_of(
          GroupInterval->second.begin(), GroupInterval->second.end(),
          [&](const auto& Item) {
            return CurrentDisplacement < Item.first &&
                   Item.first < EndDisplacement;
          });
      const bool HasDataTypeHere =
          DataTypes && DataTypes->find(Key) != DataTypes->end();
      if (HasGroupAfter && !HasDataTypeHere) {
        if (auto Expressions =
                DataObject.getByteInterval()->findSymbolicExpressionsAtOffset(
                    DataObject.getOffset() + Offset);
            !Expressions.empty()) {
          const auto Expression = Expressions.front();
          const uint64_t Width = getSymbolicExpressionSize(Expression);
          if (Width == 0 || Width > DataObject.getSize() - Offset) {
            PrettyPrinterBase::printBlockContents(os, DataObject, Offset);
            return;
          }
          const gtirb::Addr EA = *DataObject.getAddress() + Offset;
          printComments(os, gtirb::Offset(DataObject.getUUID(), Offset),
                        Width);
          std::stringstream DataLine;
          printEA(DataLine, EA);
          printSymbolicData(DataLine, Expression, Width,
                            aux_data::getEncodingType(DataObject));
          printCommentableLine(DataLine, os, EA);
          os << '\n';
          printSymbolicDataFollowingComments(os, EA);
          if (Offset + Width < DataObject.getSize())
            printBlockContents(os, DataObject, Offset + Width);
          return;
        }
        const gtirb::Addr EA = *DataObject.getAddress() + Offset;
        printComments(os, gtirb::Offset(DataObject.getUUID(), Offset), 1);
        std::stringstream DataLine;
        printEA(DataLine, EA);
        const auto Bytes = DataObject.bytes<uint8_t>();
        printByte(DataLine, static_cast<std::byte>(
                                static_cast<unsigned char>(
                                    *(Bytes.begin() + Offset))));
        printCommentableLine(DataLine, os, EA);
        os << '\n';
        if (Offset + 1 < DataObject.getSize())
          printBlockContents(os, DataObject, Offset + 1);
        return;
      }
    }
    if (DataTypes) {
      auto NextType = DataTypes->lower_bound(Key);
      if (const auto Found = DataTypes->find(Key); Found != DataTypes->end()) {
        const uint64_t Width = Found->second;
        if ((Width == 2 || Width == 4 || Width == 8) &&
            Width <= DataObject.getSize() - Offset) {
          bool HasSymbolicExpression = false;
          for (uint64_t I = 0; I < Width; ++I) {
            HasSymbolicExpression |=
                DataObject.getByteInterval()->getSymbolicExpression(
                    DataObject.getOffset() + Offset + I) != nullptr;
          }
          if (!HasSymbolicExpression) {
            const auto Bytes = DataObject.bytes<uint8_t>();
            uint64_t Value = 0;
            for (uint64_t I = 0; I < Width; ++I) {
              Value |= static_cast<uint64_t>(*(Bytes.begin() + Offset + I))
                       << (I * 8);
            }
            std::stringstream DataLine;
            const gtirb::Addr EA = *DataObject.getAddress() + Offset;
            printEA(DataLine, EA);
            if (Width == 2)
              DataLine << syntax.wordData();
            else if (Width == 4)
              DataLine << syntax.longData();
            else
              DataLine << syntax.quadData();
            DataLine << " 0" << std::hex << Value << 'H' << std::dec;
            printCommentableLine(DataLine, os, EA);
            os << '\n';
            if (Offset + Width < DataObject.getSize()) {
              printBlockContents(os, DataObject, Offset + Width);
            }
            return;
          }
        }
      }
      const bool HasTypeAtOrAfter =
          NextType != DataTypes->end() &&
          NextType->first.ElementId ==
              DataObject.getByteInterval()->getUUID() &&
          NextType->first.Displacement <
              DataObject.getOffset() + DataObject.getSize();
      if (HasTypeAtOrAfter) {
        if (auto Expressions =
                DataObject.getByteInterval()->findSymbolicExpressionsAtOffset(
                    DataObject.getOffset() + Offset);
            !Expressions.empty()) {
          const auto Expression = Expressions.front();
          const uint64_t Width = getSymbolicExpressionSize(Expression);
          if (Width == 0 || Width > DataObject.getSize() - Offset) {
            PrettyPrinterBase::printBlockContents(os, DataObject, Offset);
            return;
          }
          const gtirb::Addr EA = *DataObject.getAddress() + Offset;
          printComments(os, gtirb::Offset(DataObject.getUUID(), Offset), Width);
          std::stringstream DataLine;
          printEA(DataLine, EA);
          printSymbolicData(DataLine, Expression, Width,
                            aux_data::getEncodingType(DataObject));
          printCommentableLine(DataLine, os, EA);
          os << '\n';
          printSymbolicDataFollowingComments(os, EA);
          if (Offset + Width < DataObject.getSize()) {
            printBlockContents(os, DataObject, Offset + Width);
          }
          return;
        }

        const gtirb::Addr EA = *DataObject.getAddress() + Offset;
        printComments(os, gtirb::Offset(DataObject.getUUID(), Offset), 1);
        std::stringstream DataLine;
        printEA(DataLine, EA);
        const auto Bytes = DataObject.bytes<uint8_t>();
        printByte(DataLine, static_cast<std::byte>(
                                static_cast<unsigned char>(
                                    *(Bytes.begin() + Offset))));
        printCommentableLine(DataLine, os, EA);
        os << '\n';
        if (Offset + 1 < DataObject.getSize()) {
          printBlockContents(os, DataObject, Offset + 1);
        }
        return;
      }
    }
    PrettyPrinterBase::printBlockContents(os, DataObject, Offset);
    return;
  }

  for (uint64_t I = Offset; I < DataObject.getSize(); ++I) {
    if (DataObject.getByteInterval()->getSymbolicExpression(
            DataObject.getOffset() + I)) {
      PrettyPrinterBase::printBlockContents(os, DataObject, Offset);
      return;
    }
  }

  auto Bytes = DataObject.bytes<uint8_t>();
  for (auto It = Bytes.begin() + Offset; It != Bytes.end(); ++It) {
    if (!std::isprint(static_cast<unsigned char>(*It))) {
      PrettyPrinterBase::printBlockContents(os, DataObject, Offset);
      return;
    }
  }

  std::string Chunk;
  auto Flush = [&]() {
    if (Chunk.empty()) {
      return;
    }
    boost::replace_all(Chunk, "'", "''");
    os << syntax.string() << " '" << Chunk << "'\n";
    Chunk.clear();
  };
  for (auto It = Bytes.begin() + Offset; It != Bytes.end(); ++It) {
    if (Chunk.size() == 64) {
      Flush();
    }
    Chunk.push_back(static_cast<char>(*It));
  }
  Flush();
}

bool MasmPrettyPrinter::printExceptionDirectoryBlockContents(
    std::ostream& Os, const gtirb::DataBlock& DataObject, uint64_t Offset) {
  // An x64 PE exception directory is an array of IMAGE_RUNTIME_FUNCTION_ENTRY
  // records. Each record contains three 32-bit image-relative addresses. MASM
  // accepts the three initializers on one DWORD directive, which also preserves
  // the record structure represented by the PE directory.
  if (module.getISA() != gtirb::ISA::X64 ||
      module.getFileFormat() != gtirb::FileFormat::PE ||
      LstMode != ListingAssembler || Offset >= DataObject.getSize()) {
    return false;
  }

  const auto* ByteInterval = DataObject.getByteInterval();
  const auto* Section = ByteInterval->getSection();
  const auto DataAddress = DataObject.getAddress();
  const auto SectionAddress = Section ? Section->getAddress() : std::nullopt;
  if (!Section || !DataAddress || !SectionAddress ||
      static_cast<uint64_t>(*DataAddress) + Offset <
          static_cast<uint64_t>(*SectionAddress) ||
      (static_cast<uint64_t>(*DataAddress) + Offset -
       static_cast<uint64_t>(*SectionAddress)) % 12 != 0 ||
      (DataObject.getSize() - Offset) % 12 != 0) {
    return false;
  }

  // Validate the complete block before emitting anything. If the GTIRB does
  // not describe a regular runtime-function array, use the normal data path.
  for (uint64_t I = Offset; I < DataObject.getSize(); ++I) {
    auto Expressions = ByteInterval->findSymbolicExpressionsAtOffset(
        DataObject.getOffset() + I);
    if ((I - Offset) % 4 == 0) {
      if (Expressions.empty() ||
          getSymbolicExpressionSize(Expressions.front()) != 4) {
        return false;
      }
      const auto& Expression = Expressions.front().getSymbolicExpression();
      if (!std::holds_alternative<gtirb::SymAddrConst>(Expression) &&
          !std::holds_alternative<gtirb::SymAddrAddr>(Expression)) {
        return false;
      }
    } else if (!Expressions.empty()) {
      return false;
    }
  }

  for (uint64_t I = Offset; I < DataObject.getSize(); I += 12) {
    const gtirb::Addr EA = *DataAddress + I;
    std::stringstream DataLine;
    printEA(DataLine, EA);

    auto First = ByteInterval->findSymbolicExpressionsAtOffset(
        DataObject.getOffset() + I);
    printSymbolicDataType(DataLine, First.front(), 4, std::nullopt);
    DataLine << ' ';

    for (uint64_t Field = 0; Field < 3; ++Field) {
      if (Field != 0) {
        DataLine << ',';
      }
      auto Expressions = ByteInterval->findSymbolicExpressionsAtOffset(
          DataObject.getOffset() + I + Field * 4);
      const auto& Expression = Expressions.front().getSymbolicExpression();
      m_accum_comment.clear();
      if (const auto* SAC = std::get_if<gtirb::SymAddrConst>(&Expression)) {
        printSymbolicExpression(DataLine, SAC, true);
      } else if (const auto* SAA =
                     std::get_if<gtirb::SymAddrAddr>(&Expression)) {
        printSymbolicExpression(DataLine, SAA, true);
      } else {
        return false;
      }
    }

    printCommentableLine(DataLine, Os, EA);
    Os << '\n';
    printSymbolicDataFollowingComments(Os, EA);
  }
  return true;
}

bool MasmPrettyPrinter::printSymbolReference(std::ostream& Stream,
                                             const gtirb::Symbol* Symbol) {
  if (Symbol && Symbol->getReferent<gtirb::DataBlock>()) {
    if (std::optional<std::string> Name = getForwardedSymbolName(Symbol)) {
      Stream << "__imp_" << *Name;
      return true;
    }
  }

  return PrettyPrinterBase::printSymbolReference(Stream, Symbol);
}

void MasmPrettyPrinter::printString(std::ostream& Stream,
                                    const gtirb::DataBlock& Block,
                                    uint64_t Offset, bool NullTerminated) {
  std::string Chunk{""};

  auto Bytes = Block.bytes<uint8_t>();
  auto It = boost::make_iterator_range(Bytes.begin() + Offset, Bytes.end());
  for (uint8_t Byte : It) {
    // NOTE: MASM only supports strings smaller than 256 bytes.
    //  and  MASM only supports statements with 50 comma-separated items.
    if (Chunk.size() >= 64) {
      boost::replace_all(Chunk, "'", "''");
      Stream << syntax.tab() << syntax.string() << " '" << Chunk << "'\n";
      Chunk.clear();
    }

    // Aggegrate printable characters
    if (std::isprint(Byte)) {
      Chunk.append(1, Byte);
      continue;
    }

    // Found non-printable character, output previous chunk and print byte
    if (!Chunk.empty()) {
      boost::replace_all(Chunk, "'", "''");
      Stream << syntax.tab() << syntax.string() << " '" << Chunk << "'\n";
      Chunk.clear();
    }
    Stream << syntax.tab();
    printByte(Stream, static_cast<std::byte>(Byte));
    Stream << "\n";
  }
  if (!NullTerminated && !Chunk.empty()) {
    boost::replace_all(Chunk, "'", "''");
    Stream << syntax.tab() << syntax.string() << " '" << Chunk << "'\n";
    Chunk.clear();
  }
}

void MasmPrettyPrinter::printFooter(std::ostream& os) {
  for (const auto& Section : module.sections()) {
    if (isExceptionDirectorySection(Section)) {
      PrettyPrinterBase::printSection(os, Section);
    }
  }
  for (const auto& Section : module.sections()) {
    if (isThreadLocalSection(Section)) {
      PrettyPrinterBase::printSection(os, Section);
    }
  }
  os << '\n' << masmSyntax.end();
}

std::unique_ptr<PrettyPrinterBase>
MasmPrettyPrinterFactory::create(gtirb::Context& context,
                                 const gtirb::Module& module,
                                 const PrintingPolicy& policy) {
  static const MasmSyntax syntax{};
  return std::make_unique<MasmPrettyPrinter>(context, module, syntax, policy);
}

std::unique_ptr<PrettyPrinterBase>
UasmPrettyPrinterFactory::create(gtirb::Context& context,
                                 const gtirb::Module& module,
                                 const PrintingPolicy& policy) {
  static const MasmSyntax syntax{};
  return std::make_unique<UasmPrettyPrinter>(context, module, syntax, policy);
}
} // namespace gtirb_pprint
