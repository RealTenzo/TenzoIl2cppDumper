#ifndef IL2CPP_STRUCTS_HPP
#define IL2CPP_STRUCTS_HPP

#include <cstdint>
#include <string>
#include <vector>

#pragma pack(push, 1)

struct Il2CppGlobalMetadataHeader
{
    uint32_t sanity;
    int32_t version;
    int32_t stringLiteralOffset;
    int32_t stringLiteralCount;
    int32_t stringLiteralDataOffset;
    int32_t stringLiteralDataCount;
    int32_t stringOffset;
    int32_t stringCount;
    int32_t eventsOffset;
    int32_t eventsCount;
    int32_t propertiesOffset;
    int32_t propertiesCount;
    int32_t methodsOffset;
    int32_t methodsCount;
    int32_t parameterDefaultValuesOffset;
    int32_t parameterDefaultValuesCount;
    int32_t fieldDefaultValuesOffset;
    int32_t fieldDefaultValuesCount;
    int32_t fieldAndParameterDefaultValueDataOffset;
    int32_t fieldAndParameterDefaultValueDataCount;
    int32_t fieldMarshaledSizesOffset;
    int32_t fieldMarshaledSizesCount;
    int32_t parametersOffset;
    int32_t parametersCount;
    int32_t fieldsOffset;
    int32_t fieldsCount;
    int32_t genericParametersOffset;
    int32_t genericParametersCount;
    int32_t genericParameterConstraintsOffset;
    int32_t genericParameterConstraintsCount;
    int32_t genericContainersOffset;
    int32_t genericContainersCount;
    int32_t nestedTypesOffset;
    int32_t nestedTypesCount;
    int32_t interfacesOffset;
    int32_t interfacesCount;
    int32_t vtableMethodsOffset;
    int32_t vtableMethodsCount;
    int32_t interfaceOffsetsOffset;
    int32_t interfaceOffsetsCount;
    int32_t typeDefinitionsOffset;
    int32_t typeDefinitionsCount;
    int32_t imagesOffset;
    int32_t imagesCount;
    int32_t assembliesOffset;
    int32_t assembliesCount;
};

struct Il2CppImageDefinition
{
    int32_t nameIndex;
    int32_t assemblyIndex;
    int32_t typeStart;
    uint32_t typeCount;
    int32_t exportedTypeStart;
    uint32_t exportedTypeCount;
    int32_t entryPointIndex;
    int32_t token;
    int32_t customAttributeStart;
    uint32_t customAttributeCount;
};

struct Il2CppTypeDefinition
{
    int32_t nameIndex;
    int32_t namespaceIndex;
    int32_t customAttributeIndex;
    int32_t byvalTypeIndex;
    int32_t byrefTypeIndex;

    int32_t declaringTypeIndex;
    int32_t parentIndex;
    int32_t elementTypeIndex;

    int32_t rgctxStartIndex;
    int32_t rgctxCount;

    int32_t genericContainerIndex;

    uint32_t flags;

    int32_t fieldStart;
    int32_t methodStart;
    int32_t eventStart;
    int32_t propertyStart;
    int32_t nestedTypesStart;
    int32_t interfacesStart;
    int32_t vtableStart;
    int32_t interfaceOffsetsStart;

    uint16_t method_count;
    uint16_t property_count;
    uint16_t field_count;
    uint16_t event_count;
    uint16_t nested_type_count;
    uint16_t interface_count;
    uint16_t vtable_count;
    uint16_t interface_offsets_count;

    uint32_t bitfield;
    uint32_t token;
};

struct Il2CppFieldDefinition
{
    int32_t nameIndex;
    int32_t typeIndex;
    uint32_t token;
};

struct Il2CppMethodDefinition
{
    int32_t nameIndex;
    int32_t declaringType;
    int32_t returnType;
    int32_t parameterStart;
    int32_t customAttributeIndex;
    int32_t genericContainerIndex;
    int32_t methodIndex;
    int32_t invokerIndex;
    int32_t delegateWrapperIndex;
    int32_t rgctxStartIndex;
    int32_t rgctxCount;
    uint32_t token;
    uint16_t flags;
    uint16_t iflags;
    uint16_t slot;
    uint16_t parameterCount;
};

struct Il2CppParameterDefinition
{
    int32_t nameIndex;
    uint32_t token;
    int32_t customAttributeIndex;
    int32_t typeIndex;
};

struct Il2CppPropertyDefinition
{
    int32_t nameIndex;
    int32_t get;
    int32_t set;
    uint32_t attrs;
    uint32_t token;
};

struct Il2CppStringLiteral
{
    uint32_t length;
    int32_t dataIndex;
};

#pragma pack(pop)

#endif
