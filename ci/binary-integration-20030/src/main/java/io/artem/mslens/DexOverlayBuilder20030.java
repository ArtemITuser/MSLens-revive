package io.artem.mslens;

import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.DexFileFactory;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.MethodImplementation;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.TypeReference;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.ImmutableField;
import org.jf.dexlib2.immutable.value.ImmutableIntEncodedValue;
import org.jf.dexlib2.writer.pool.DexPool;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Full AndroidX binary overlay candidate for MS Lens 16.0.20729.20028.
 *
 * The builder replaces only class descriptors present in both the Lens DEX set
 * and the newly resolved Android runtime. New dependency classes are added.
 * Resource R classes are intentionally retained from Lens; this workflow does
 * not rewrite resources. Every old call-site and every reference from a new
 * class is checked against the combined old/new class graph before writing.
 */
public final class DexOverlayBuilder20030 {
    private static final int MAX_CLASSES_PER_DEX = 2800;

    private final Map<String, ClassDef> oldClasses = new LinkedHashMap<>();
    private final Map<String, ClassDef> newClasses = new LinkedHashMap<>();
    private final Set<String> removeFromOld = new LinkedHashSet<>();
    private final Map<String, ClassDef> overlay = new LinkedHashMap<>();

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            throw new IllegalArgumentException(
                "Usage: DexOverlayBuilder20030 <old-dex-dir> <new-android-dex-dir> <output-dir>");
        }
        new DexOverlayBuilder20030().run(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]));
    }

    private void run(Path oldDir, Path newDir, Path outputDir) throws Exception {
        Files.createDirectories(outputDir);
        loadDirectory(oldDir, oldClasses);
        loadDirectory(newDir, newClasses);

        if (oldClasses.isEmpty() || newClasses.isEmpty()) {
            throw new IllegalStateException("Old or new DEX input set is empty");
        }

        selectOverlay();
        addTagOnlyResourceIds();
        validateReplacementCallSites();
        validateOverlayDependencies();
        writeDexFiles(oldDir, newDir, outputDir);
        verifyUniqueTypes(outputDir);

        Map<String, Integer> prefixCounts = new TreeMap<>();
        for (String type : overlay.keySet()) {
            String prefix = logicalPrefix(type);
            prefixCounts.merge(prefix, 1, Integer::sum);
        }

        List<String> report = new ArrayList<>();
        report.add("MS Lens 20030 — broad AndroidX binary overlay audit");
        report.add("Baseline DEX classes: " + oldClasses.size());
        report.add("Resolved Android runtime DEX classes: " + newClasses.size());
        report.add("Old definitions replaced: " + removeFromOld.size());
        report.add("New/replacement classes in overlay: " + overlay.size());
        report.add("");
        report.add("Overlay class counts by namespace:");
        for (Map.Entry<String, Integer> entry : prefixCounts.entrySet()) {
            report.add("  " + entry.getKey() + "\t" + entry.getValue());
        }
        report.add("");
        report.add("Room 2.8.5 was deliberately excluded: old Lens paging code calls LimitOffsetDataSource.invalidate()V, absent from the new API; existing Room 2.6.0 classes remain.");
        report.add("Credentials/Play Services Auth 1.6.0 was deliberately excluded: new adapters reference GMS IdentityCredentials and BlockStore APIs absent from the Lens APK; existing Credentials 1.2.2 remains.");
        report.add("WorkManager 2.12.0 was deliberately excluded with Room: its generated DAO/database classes require Room 2.8 APIs; original WorkManager 2.7.1 remains.");
        report.add("Biometric, Core ViewTree, CustomView PoolingContainer and NavigationEvent classes were excluded because their new AARs require resource IDs absent from the Lens resource table.");
        report.add("WebKit 1.18.0 remains unchanged to preserve its Chromium Support Library boundary interface closure.");
        report.add("Security Crypto 1.1.0 remains unchanged because the new implementation requires Tink KeyTemplates not present in the Lens runtime; no data migration was attempted.");
        report.add("CameraX 1.6.2 remains unchanged: the published Camera2 Pipe bytecode references the missing default-package Camera2StreamConfigurationMap class.");
        report.add("ProfileInstaller 1.3.1, Kotlin, Coroutines and Guava remain unchanged: their new bytecode references a D8-generated atomic forwarding helper not present as a stable input class. DataStore 1.0.0 remains unchanged because DataStore 1.3.0 requires Kotlin coroutine SpillingKt, absent from the baseline runtime. Lifecycle 2.11.0 serialization extensions remain on the baseline because they require kotlinx.serialization, which Lens does not bundle.");
        report.add("Four synthetic R$id constants were added only for View.setTag keys: Core ViewTree, PoolingContainer and NavigationEvent. They are reserved 0x7fefxxxx tag keys, not dereferenced resources.");
        report.add("Resource R classes were not replaced.");
        report.add("resources.arsc and compiled res/* entries are intentionally preserved from 20028.");
        report.add("Old resource/attribute IDs and styleable arrays therefore remain the Lens versions.");
        report.add("");
        report.add("Static DEX checks: PASS");
        report.add("Runtime/device checks: NOT PERFORMED");
        Files.write(outputDir.resolve("overlay-report.txt"), report);
        System.out.println(String.join(System.lineSeparator(), report));
    }

    private void loadDirectory(Path dir, Map<String, ClassDef> destination) throws IOException {
        List<Path> dexFiles;
        try (Stream<Path> stream = Files.list(dir)) {
            dexFiles = stream
                .filter(p -> p.getFileName().toString().matches("classes([2-9][0-9]*)?\\.dex"))
                .sorted(Comparator.comparingInt(DexOverlayBuilder20030::dexIndex))
                .collect(Collectors.toList());
        }
        if (dexFiles.isEmpty()) {
            throw new IOException("No classes*.dex files found in " + dir);
        }
        for (Path path : dexFiles) {
            DexFile dex = DexFileFactory.loadDexFile(path.toFile(), Opcodes.getDefault());
            for (ClassDef cls : dex.getClasses()) {
                ClassDef previous = destination.putIfAbsent(cls.getType(), cls);
                if (previous != null) {
                    throw new IllegalStateException(
                        "Duplicate class in input DEX set: " + cls.getType() + " (" + path + ")");
                }
            }
        }
        System.out.println("Loaded " + dexFiles.size() + " DEX files from " + dir);
    }

    private static int dexIndex(Path path) {
        String name = path.getFileName().toString();
        if (name.equals("classes.dex")) return 1;
        return Integer.parseInt(name.substring(7, name.length() - 4));
    }

    private void selectOverlay() {
        for (Map.Entry<String, ClassDef> entry : newClasses.entrySet()) {
            String type = entry.getKey();
            if (isCandidateNamespace(type) && !isResourceOrBuildConfig(type)
                && !type.startsWith("Landroidx/room/")
                && !type.startsWith("Landroidx/datastore/")
                && !type.startsWith("Landroidx/lifecycle/serialization/")
                && !type.startsWith("Landroidx/savedstate/serialization/")
                && !type.startsWith("Landroidx/credentials/")
                && !type.startsWith("Landroidx/work/")
                && !type.startsWith("Landroidx/biometric/")
                && !type.startsWith("Landroidx/webkit/")
                && !type.startsWith("Landroidx/security/crypto/")
                && !type.startsWith("Landroidx/camera/")
                && !type.startsWith("Landroidx/profileinstaller/")
                && !type.startsWith("Lkotlin/")
                && !type.startsWith("Lkotlinx/")
                && !type.startsWith("Lcom/google/common/")
                && !type.equals("Landroidx/lifecycle/AtomicReference;")) {
                overlay.put(type, entry.getValue());
            }
        }
        if (overlay.isEmpty()) {
            throw new IllegalStateException("No AndroidX/runtime classes selected for overlay");
        }

        // Удаляем старое определение только тогда, когда для него действительно
        // есть новое определение с тем же точным DEX descriptor.
        for (String oldType : oldClasses.keySet()) {
            if (overlay.containsKey(oldType)) {
                removeFromOld.add(oldType);
            }
        }

        if (overlay.size() == removeFromOld.size()) {
            System.out.println("No new classes are being added; all selected descriptors are replacements.");
        }
    }


    /**
     * Adds only R$id constants used exclusively as View.setTag(int) keys.
     *
     * These keys do not point to layouts, drawables, strings or other resources;
     * View.setTag only requires an application-range integer key. We reserve
     * type byte 0xEF and distinct entry IDs so they cannot collide with the
     * normal 0x7f resource IDs stored in the original Lens resource table.
     */
    private void addTagOnlyResourceIds() {
        addTagOnlyResourceClass("Landroidx/core/viewtree/R$id;",
            Map.of("view_tree_disjoint_parent", 0x7fef0001));
        addTagOnlyResourceClass("Landroidx/customview/poolingcontainer/R$id;",
            Map.of(
                "pooling_container_listener_holder_tag", 0x7fef0002,
                "is_pooling_container_tag", 0x7fef0003
            ));
        addTagOnlyResourceClass("Landroidx/navigationevent/R$id;",
            Map.of("view_tree_navigation_event_dispatcher_owner", 0x7fef0004));
    }

    private void addTagOnlyResourceClass(String descriptor, Map<String, Integer> ids) {
        ClassDef old = oldClasses.get(descriptor);
        List<Field> fields = new ArrayList<>();
        Set<String> existing = new LinkedHashSet<>();
        if (old != null) {
            for (Field field : old.getFields()) {
                fields.add(field);
                existing.add(field.getName());
            }
        }

        int fieldFlags = AccessFlags.PUBLIC.getValue()
            | AccessFlags.STATIC.getValue()
            | AccessFlags.FINAL.getValue();
        for (Map.Entry<String, Integer> entry : ids.entrySet()) {
            if (existing.add(entry.getKey())) {
                fields.add(new ImmutableField(
                    descriptor,
                    entry.getKey(),
                    "I",
                    fieldFlags,
                    new ImmutableIntEncodedValue(entry.getValue()),
                    Collections.emptySet(),
                    Collections.emptySet()
                ));
            }
        }

        int classFlags = old == null
            ? AccessFlags.PUBLIC.getValue() | AccessFlags.FINAL.getValue()
            : old.getAccessFlags();
        String superclass = old == null ? "Ljava/lang/Object;" : old.getSuperclass();
        Collection<String> interfaces = old == null ? Collections.emptyList() : old.getInterfaces();
        String sourceFile = old == null ? null : old.getSourceFile();
        Collection<? extends org.jf.dexlib2.iface.Annotation> annotations =
            old == null ? Collections.emptySet() : old.getAnnotations();
        Iterable<? extends Method> methods = old == null ? Collections.emptyList() : old.getMethods();

        ClassDef patched = new ImmutableClassDef(
            descriptor, classFlags, superclass, interfaces, sourceFile, annotations, fields, methods
        );
        overlay.put(descriptor, patched);
        if (old != null) removeFromOld.add(descriptor);
    }

    private static boolean isCandidateNamespace(String type) {
        return type.startsWith("Landroidx/")
            || type.startsWith("Lcom/google/android/material/")
            || type.startsWith("Lcom/google/dagger/")
            || type.startsWith("Ldagger/")
            || type.startsWith("Lkotlin/")
            || type.startsWith("Lkotlinx/")
            || type.startsWith("Lcom/google/common/")
            || type.startsWith("Lcom/google/errorprone/")
            || type.startsWith("Lcom/google/j2objc/")
            || type.startsWith("Lorg/checkerframework/")
            || type.startsWith("Lorg/jspecify/")
            || type.startsWith("Lorg/jetbrains/annotations/")
            || type.startsWith("Ljakarta/inject/");
    }

    private static boolean isResourceOrBuildConfig(String type) {
        return type.matches("L[^;]+/R(\\$[^;]+)?;")
            || type.endsWith("/BuildConfig;");
    }

    private static String logicalPrefix(String descriptor) {
        String value = descriptor.startsWith("L") ? descriptor.substring(1) : descriptor;
        int slash = value.indexOf('/');
        if (slash < 0) return value;
        int second = value.indexOf('/', slash + 1);
        return second < 0 ? value.substring(0, slash) : value.substring(0, second);
    }

    private void validateReplacementCallSites() {
        List<String> errors = new ArrayList<>();
        for (ClassDef caller : oldClasses.values()) {
            if (removeFromOld.contains(caller.getType())) continue;

            for (Field field : caller.getFields()) {
                checkReplacedTypeReference(caller.getType(), field.getType(), errors);
            }
            for (Method method : caller.getMethods()) {
                checkReplacedTypeReference(caller.getType(), method.getReturnType(), errors);
                for (CharSequence parameter : method.getParameterTypes()) {
                    checkReplacedTypeReference(caller.getType(), parameter.toString(), errors);
                }
                MethodImplementation implementation = method.getImplementation();
                if (implementation == null) continue;
                for (Instruction instruction : implementation.getInstructions()) {
                    if (!(instruction instanceof ReferenceInstruction)) continue;
                    validateOldReference(caller.getType(),
                        ((ReferenceInstruction) instruction).getReference(), errors);
                }
            }
        }
        failIfAny("Existing Lens call sites cannot resolve against the new class definitions", errors);
    }

    private void checkReplacedTypeReference(String caller, String type, List<String> errors) {
        String component = type;
        while (component.startsWith("[")) component = component.substring(1);
        if (removeFromOld.contains(component) && !overlay.containsKey(component)) {
            errors.add(caller + " -> replaced type has no new definition: " + type);
        }
    }

    private void validateOldReference(String caller, Reference reference, List<String> errors) {
        if (reference instanceof MethodReference) {
            MethodReference method = (MethodReference) reference;
            String owner = method.getDefiningClass();
            if (overlay.containsKey(owner)) {
                validateMethodReference(caller, method, errors, false);
            }
        } else if (reference instanceof FieldReference) {
            FieldReference field = (FieldReference) reference;
            String owner = field.getDefiningClass();
            if (overlay.containsKey(owner)) {
                validateFieldReference(caller, field, errors, false);
            }
        } else if (reference instanceof TypeReference) {
            checkReplacedTypeReference(caller, ((TypeReference) reference).getType(), errors);
        }
    }

    private void validateOverlayDependencies() {
        List<String> errors = new ArrayList<>();
        for (ClassDef cls : overlay.values()) {
            if (cls.getSuperclass() != null) {
                checkTypeReference(cls.getType(), cls.getSuperclass(), errors);
            }
            for (String iface : cls.getInterfaces()) {
                checkTypeReference(cls.getType(), iface, errors);
            }
            for (Field field : cls.getFields()) {
                checkTypeReference(cls.getType(), field.getType(), errors);
            }
            for (Method method : cls.getMethods()) {
                checkTypeReference(cls.getType(), method.getReturnType(), errors);
                for (CharSequence parameter : method.getParameterTypes()) {
                    checkTypeReference(cls.getType(), parameter.toString(), errors);
                }
                MethodImplementation implementation = method.getImplementation();
                if (implementation == null) continue;
                for (Instruction instruction : implementation.getInstructions()) {
                    if (!(instruction instanceof ReferenceInstruction)) continue;
                    Reference reference = ((ReferenceInstruction) instruction).getReference();
                    if (reference instanceof MethodReference) {
                        validateMethodReference(cls.getType(), (MethodReference) reference, errors, true);
                    } else if (reference instanceof FieldReference) {
                        validateFieldReference(cls.getType(), (FieldReference) reference, errors, true);
                    } else if (reference instanceof TypeReference) {
                        checkTypeReference(cls.getType(), ((TypeReference) reference).getType(), errors);
                    }
                }
            }
        }
        failIfAny("New dependency overlay has unresolved class/API references", errors);
    }

    private void validateMethodReference(String caller, MethodReference ref,
                                         List<String> errors, boolean fromOverlay) {
        String owner = ref.getDefiningClass();
        if (isPlatform(owner)) return;
        if (resolveClass(owner) == null) {
            errors.add(caller + " -> missing class " + owner + " for method " + methodKey(ref));
            return;
        }
        if (!hasMethod(owner, ref.getName(), ref.getParameterTypes(), ref.getReturnType(),
                new LinkedHashSet<>())) {
            errors.add(caller + " -> missing method " + methodKey(ref)
                + (fromOverlay ? " [new implementation]" : " [old caller]"));
        }
    }

    private void validateFieldReference(String caller, FieldReference ref,
                                        List<String> errors, boolean fromOverlay) {
        String owner = ref.getDefiningClass();
        if (isPlatform(owner)) return;
        if (resolveClass(owner) == null) {
            errors.add(caller + " -> missing class " + owner + " for field " + fieldKey(ref));
            return;
        }
        if (!hasField(owner, ref.getName(), ref.getType(), new LinkedHashSet<>())) {
            errors.add(caller + " -> missing field " + fieldKey(ref)
                + (fromOverlay ? " [new implementation]" : " [old caller]"));
        }
    }

    private ClassDef resolveClass(String owner) {
        ClassDef replacement = overlay.get(owner);
        if (replacement != null) return replacement;
        if (removeFromOld.contains(owner)) return null;
        return oldClasses.get(owner);
    }

    private boolean hasMethod(String owner, String name, List<? extends CharSequence> params,
                              String returnType, Set<String> visited) {
        if (isPlatform(owner) || owner.startsWith("[")) return true;
        if (!visited.add(owner)) return false;
        ClassDef cls = resolveClass(owner);
        if (cls == null) return false;

        for (Method candidate : cls.getMethods()) {
            if (candidate.getName().equals(name)
                && candidate.getReturnType().equals(returnType)
                && sameTypes(candidate.getParameterTypes(), params)) {
                return true;
            }
        }
        String parent = cls.getSuperclass();
        if (parent != null && hasMethod(parent, name, params, returnType, visited)) return true;
        for (String iface : cls.getInterfaces()) {
            if (hasMethod(iface, name, params, returnType, visited)) return true;
        }
        return false;
    }

    private boolean hasField(String owner, String name, String type, Set<String> visited) {
        if (isPlatform(owner) || owner.startsWith("[")) return true;
        if (!visited.add(owner)) return false;
        ClassDef cls = resolveClass(owner);
        if (cls == null) return false;

        for (Field candidate : cls.getFields()) {
            if (candidate.getName().equals(name) && candidate.getType().equals(type)) return true;
        }
        String parent = cls.getSuperclass();
        if (parent != null && hasField(parent, name, type, visited)) return true;
        for (String iface : cls.getInterfaces()) {
            if (hasField(iface, name, type, visited)) return true;
        }
        return false;
    }

    private static boolean sameTypes(List<? extends CharSequence> a,
                                     List<? extends CharSequence> b) {
        if (a.size() != b.size()) return false;
        for (int i = 0; i < a.size(); i++) {
            if (!a.get(i).toString().equals(b.get(i).toString())) return false;
        }
        return true;
    }

    private void checkTypeReference(String caller, String type, List<String> errors) {
        String component = type;
        while (component.startsWith("[")) component = component.substring(1);
        if (isPrimitive(component) || isPlatform(component)) return;
        if (overlay.containsKey(component)) return;
        if (oldClasses.containsKey(component) && !removeFromOld.contains(component)) return;
        errors.add(caller + " -> unresolved type " + type);
    }

    private static boolean isPrimitive(String type) {
        return type.length() == 1 && "VZBSCIJFD".contains(type);
    }

    private static boolean isPlatform(String type) {
        return type.startsWith("[")
            || type.startsWith("Ljava/")
            || type.startsWith("Ljavax/")
            || type.startsWith("Landroid/")
            || type.startsWith("Ldalvik/")
            || type.startsWith("Lsun/")
            || type.startsWith("Lorg/xml/")
            || type.startsWith("Lorg/w3c/")
            || type.startsWith("Lorg/xmlpull/")
            || type.startsWith("Lorg/json/")
            || type.startsWith("Lorg/apache/")
            || type.startsWith("Lorg/ietf/")
            || type.startsWith("Lj$/");
    }

    private static String methodKey(MethodReference ref) {
        return ref.getDefiningClass() + "->" + ref.getName()
            + "(" + String.join("", ref.getParameterTypes()) + ")" + ref.getReturnType();
    }

    private static String fieldKey(FieldReference ref) {
        return ref.getDefiningClass() + "->" + ref.getName() + ":" + ref.getType();
    }

    private static void failIfAny(String headline, List<String> errors) {
        if (errors.isEmpty()) return;
        StringBuilder message = new StringBuilder(headline)
            .append(" (").append(errors.size()).append("):");
        int limit = Math.min(errors.size(), 120);
        for (int i = 0; i < limit; i++) {
            message.append(System.lineSeparator()).append("  ").append(errors.get(i));
        }
        if (errors.size() > limit) message.append(System.lineSeparator()).append("  ...");
        throw new IllegalStateException(message.toString());
    }

    private void writeDexFiles(Path oldDir, Path newDir, Path outputDir) throws IOException {
        List<Path> oldDexFiles = listDexFiles(oldDir);
        List<Path> newDexFiles = listDexFiles(newDir);
        for (int i = 0; i < oldDexFiles.size(); i++) {
            Path sourcePath = oldDexFiles.get(i);
            String name = sourcePath.getFileName().toString();
            DexFile original = DexFileFactory.loadDexFile(sourcePath.toFile(), Opcodes.getDefault());
            List<ClassDef> kept = new ArrayList<>();
            for (ClassDef cls : original.getClasses()) {
                if (!removeFromOld.contains(cls.getType())) kept.add(cls);
            }
            DexPool.writeTo(outputDir.resolve(name).toString(),
                new ImmutableDexFile(original.getOpcodes(), kept));
        }

        DexFile newSource = DexFileFactory.loadDexFile(newDexFiles.get(0).toFile(), Opcodes.getDefault());
        List<ClassDef> selected = new ArrayList<>(overlay.values());
        selected.sort(Comparator.comparing(ClassDef::getType));

        int part = 0;
        for (int start = 0; start < selected.size(); start += MAX_CLASSES_PER_DEX) {
            int end = Math.min(start + MAX_CLASSES_PER_DEX, selected.size());
            List<ClassDef> chunk = selected.subList(start, end);
            part++;
            String name = "classes" + (oldDexFiles.size() + part) + ".dex";
            DexPool.writeTo(outputDir.resolve(name).toString(),
                new ImmutableDexFile(newSource.getOpcodes(), new ArrayList<>(chunk)));
        }
        System.out.println("Wrote " + oldDexFiles.size() + " rewritten baseline DEX files and "
            + part + " new overlay DEX files.");
    }

    private static List<Path> listDexFiles(Path dir) throws IOException {
        try (Stream<Path> stream = Files.list(dir)) {
            return stream
                .filter(p -> p.getFileName().toString().matches("classes([2-9][0-9]*)?\\.dex"))
                .sorted(Comparator.comparingInt(DexOverlayBuilder20030::dexIndex))
                .collect(Collectors.toList());
        }
    }

    private void verifyUniqueTypes(Path outputDir) throws IOException {
        Set<String> seen = new LinkedHashSet<>();
        List<Path> outputDex = listDexFiles(outputDir);
        for (Path path : outputDex) {
            DexFile dex = DexFileFactory.loadDexFile(path.toFile(), Opcodes.getDefault());
            for (ClassDef cls : dex.getClasses()) {
                if (!seen.add(cls.getType())) {
                    throw new IllegalStateException("Duplicate class in output set: " + cls.getType());
                }
            }
        }
        if (!seen.containsAll(overlay.keySet())) {
            throw new IllegalStateException("Some requested overlay classes are missing from output");
        }
        System.out.println("Unique DEX types verified: " + seen.size());
    }
}
