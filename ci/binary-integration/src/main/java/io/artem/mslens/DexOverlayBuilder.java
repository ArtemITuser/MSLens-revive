package io.artem.mslens;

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
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.writer.pool.DexPool;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Builds a narrow AndroidX binary overlay for Lens 16.0.20729.20026.
 *
 * The tool does not rewrite call sites. It only swaps classes after validating
 * every old call/type/field reference against the new public classes and
 * validating dependencies referenced by the new implementations.
 */
public final class DexOverlayBuilder {
    private static final String EXIF_PREFIX = "Landroidx/exifinterface/media/";
    private static final String TRACE = "Landroidx/tracing/Trace;";
    private static final String TRACE_API29 = "Landroidx/tracing/TraceApi29Impl;";
    private static final Set<String> TRACE_OLD_HELPERS = Set.of(
            "Landroidx/tracing/a;",
            "Landroidx/tracing/b;",
            "Landroidx/tracing/c;"
    );

    private final Map<String, ClassDef> oldClasses = new LinkedHashMap<>();
    private final Map<String, ClassDef> newClasses = new LinkedHashMap<>();
    private final Set<String> removeFromOld = new LinkedHashSet<>();
    private final Map<String, ClassDef> overlay = new LinkedHashMap<>();

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            throw new IllegalArgumentException(
                    "Usage: DexOverlayBuilder <old-dex-dir> <new-android-dex-dir> <output-dir>");
        }
        new DexOverlayBuilder().run(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]));
    }

    private void run(Path oldDir, Path newDir, Path outputDir) throws Exception {
        Files.createDirectories(outputDir);
        loadDirectory(oldDir, "classes", 5, oldClasses);
        loadDirectory(newDir, "classes", 3, newClasses);

        selectOverlay();
        validateReplacementCallSites();
        validateOverlayDependencies();
        writeDexFiles(oldDir, newDir, outputDir);
        verifyUniqueTypes(outputDir);

        List<String> report = new ArrayList<>();
        report.add("MS Lens binary DEX overlay validation");
        report.add("Old DEX classes: " + oldClasses.size());
        report.add("New Android DEX classes available: " + newClasses.size());
        report.add("Removed old definitions: " + removeFromOld.size());
        report.add("Added definitions: " + overlay.size());
        report.add("");
        report.add("Selected classes:");
        for (String type : new TreeSet<>(overlay.keySet())) {
            report.add("  + " + type);
        }
        report.add("");
        report.add("Removed old classes:");
        for (String type : new TreeSet<>(removeFromOld)) {
            report.add("  - " + type);
        }
        report.add("");
        report.add("Static DEX checks: PASS");
        report.add("Runtime/device checks: NOT PERFORMED");
        Files.write(outputDir.resolve("overlay-report.txt"), report);
        System.out.println(String.join(System.lineSeparator(), report));
    }

    private void loadDirectory(Path dir, String prefix, int count,
                               Map<String, ClassDef> destination) throws IOException {
        for (int i = 1; i <= count; i++) {
            String name = i == 1 ? prefix + ".dex" : prefix + i + ".dex";
            Path path = dir.resolve(name);
            if (!Files.isRegularFile(path)) {
                throw new IOException("Missing DEX file: " + path);
            }
            DexFile dex = DexFileFactory.loadDexFile(path.toFile(), Opcodes.getDefault());
            for (ClassDef cls : dex.getClasses()) {
                ClassDef previous = destination.putIfAbsent(cls.getType(), cls);
                if (previous != null) {
                    throw new IllegalStateException("Duplicate class in input DEX set: " + cls.getType());
                }
            }
        }
    }

    private void selectOverlay() {
        for (Map.Entry<String, ClassDef> entry : newClasses.entrySet()) {
            String type = entry.getKey();
            if (type.startsWith(EXIF_PREFIX)
                    || type.equals(TRACE)
                    || type.equals(TRACE_API29)) {
                overlay.put(type, entry.getValue());
            }
        }
        if (!overlay.containsKey("Landroidx/exifinterface/media/ExifInterface;")
                || !overlay.containsKey(TRACE)
                || !overlay.containsKey(TRACE_API29)) {
            throw new IllegalStateException("Required updated ExifInterface/Tracing classes were not found");
        }

        for (String oldType : oldClasses.keySet()) {
            if (oldType.startsWith(EXIF_PREFIX)
                    || oldType.equals(TRACE)
                    || TRACE_OLD_HELPERS.contains(oldType)) {
                removeFromOld.add(oldType);
            }
        }

        for (String oldType : removeFromOld) {
            if (!overlay.containsKey(oldType)) {
                // Old implementation helpers must disappear; only public API
                // classes that survive by the same descriptor need a replacement.
                if (oldType.equals(TRACE)) {
                    throw new IllegalStateException("Updated Trace class missing");
                }
            }
        }
        for (String newType : overlay.keySet()) {
            if (oldClasses.containsKey(newType) && !removeFromOld.contains(newType)) {
                throw new IllegalStateException("Overlay would duplicate existing class: " + newType);
            }
        }
    }

    private void validateReplacementCallSites() {
        List<String> errors = new ArrayList<>();
        for (ClassDef caller : oldClasses.values()) {
            if (removeFromOld.contains(caller.getType())) continue;

            for (Field field : caller.getFields()) {
                checkRemovedTypeReference(caller.getType(), field.getType(), errors);
            }
            for (Method method : caller.getMethods()) {
                checkRemovedTypeReference(caller.getType(), method.getReturnType(), errors);
                for (CharSequence parameter : method.getParameterTypes()) {
                    checkRemovedTypeReference(caller.getType(), parameter.toString(), errors);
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
        failIfAny("Lens call sites referencing replaced classes cannot resolve", errors);
    }

    private void checkRemovedTypeReference(String caller, String type, List<String> errors) {
        String component = type;
        while (component.startsWith("[")) component = component.substring(1);
        if (removeFromOld.contains(component) && !overlay.containsKey(component)) {
            errors.add(caller + " -> removed type has no replacement: " + type);
        }
    }

    private void validateOldReference(String caller, Reference reference, List<String> errors) {
        if (reference instanceof MethodReference) {
            MethodReference method = (MethodReference) reference;
            String owner = method.getDefiningClass();
            if (removeFromOld.contains(owner) || overlay.containsKey(owner)) {
                if (!overlay.containsKey(owner)) {
                    errors.add(caller + " -> old call targets removed class " + owner);
                } else {
                    validateMethodReference(caller, method, errors, false);
                }
            }
        } else if (reference instanceof FieldReference) {
            FieldReference field = (FieldReference) reference;
            String owner = field.getDefiningClass();
            if (removeFromOld.contains(owner) || overlay.containsKey(owner)) {
                if (!overlay.containsKey(owner)) {
                    errors.add(caller + " -> old field access targets removed class " + owner);
                } else {
                    validateFieldReference(caller, field, errors, false);
                }
            }
        } else if (reference instanceof TypeReference) {
            checkRemovedTypeReference(caller, ((TypeReference) reference).getType(), errors);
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
        failIfAny("Updated library implementation has unresolved dependencies", errors);
    }

    private void validateOldReference(String caller, Reference reference, List<String> errors) {
        if (reference instanceof MethodReference) {
            validateMethodReference(caller, (MethodReference) reference, errors, false);
        } else if (reference instanceof FieldReference) {
            validateFieldReference(caller, (FieldReference) reference, errors, false);
        } else if (reference instanceof TypeReference) {
            checkTypeReference(caller, ((TypeReference) reference).getType(), errors);
        }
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
        return type.startsWith("Ljava/")
                || type.startsWith("Ljavax/")
                || type.startsWith("Landroid/")
                || type.startsWith("Ldalvik/")
                || type.startsWith("Lorg/xml/")
                || type.startsWith("Lorg/w3c/")
                || type.startsWith("Lorg/xmlpull/")
                || type.startsWith("Lorg/json/")
                || type.startsWith("Lorg/apache/")
                || type.startsWith("Lorg/ietf/")
                || type.startsWith("Lsun/")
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
        int limit = Math.min(errors.size(), 80);
        for (int i = 0; i < limit; i++) message.append(System.lineSeparator()).append("  ").append(errors.get(i));
        if (errors.size() > limit) message.append(System.lineSeparator()).append("  ...");
        throw new IllegalStateException(message.toString());
    }

    private void writeDexFiles(Path oldDir, Path newDir, Path outputDir) throws IOException {
        for (int i = 1; i <= 5; i++) {
            String name = i == 1 ? "classes.dex" : "classes" + i + ".dex";
            DexFile original = DexFileFactory.loadDexFile(oldDir.resolve(name).toFile(), Opcodes.getDefault());
            List<ClassDef> kept = new ArrayList<>();
            for (ClassDef cls : original.getClasses()) {
                if (!removeFromOld.contains(cls.getType())) kept.add(cls);
            }
            DexPool.writeTo(outputDir.resolve(name).toString(),
                    new ImmutableDexFile(original.getOpcodes(), kept));
        }
        DexFile source = DexFileFactory.loadDexFile(
                newDir.resolve("classes.dex").toFile(),
                Opcodes.getDefault());
        // Overlay classes come from all three D8 files; use a single DEX pool
        // with the opcode set from the D8 output.
        DexPool.writeTo(outputDir.resolve("classes6.dex").toString(),
                new ImmutableDexFile(source.getOpcodes(), new ArrayList<>(overlay.values())));
    }

    private void verifyUniqueTypes(Path outputDir) throws IOException {
        Set<String> seen = new LinkedHashSet<>();
        for (int i = 1; i <= 6; i++) {
            String name = i == 1 ? "classes.dex" : "classes" + i + ".dex";
            DexFile dex = DexFileFactory.loadDexFile(outputDir.resolve(name).toFile(), Opcodes.getDefault());
            for (ClassDef cls : dex.getClasses()) {
                if (!seen.add(cls.getType())) {
                    throw new IllegalStateException("Duplicate class in output set: " + cls.getType());
                }
            }
        }
        if (!seen.containsAll(overlay.keySet())) {
            throw new IllegalStateException("Some requested overlay classes are missing from output");
        }
    }
}
