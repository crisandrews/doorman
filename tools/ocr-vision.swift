// Local OCR with Vision (macOS). Reads a PNG from stdin and writes the recognized text to stdout.
// It writes no files and uses no network. The doorman uses it to check screenshots IN MEMORY:
// the screenshot never touches the disk.
import Foundation
import Vision
import CoreGraphics
import ImageIO

let data = FileHandle.standardInput.readDataToEndOfFile()
guard let source = CGImageSourceCreateWithData(data as CFData, nil),
      let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
    FileHandle.standardError.write("ocr: invalid image\n".data(using: .utf8)!)
    exit(2)
}

let request = VNRecognizeTextRequest()
request.recognitionLevel = .accurate
request.usesLanguageCorrection = false
request.recognitionLanguages = ["es-ES", "en-US"]

let handler = VNImageRequestHandler(cgImage: image, options: [:])
do {
    try handler.perform([request])
} catch {
    FileHandle.standardError.write("ocr: Vision failed\n".data(using: .utf8)!)
    exit(3)
}

var lines: [String] = []
for observation in request.results ?? [] {
    for candidate in observation.topCandidates(3) {
        lines.append(candidate.string)
    }
}
print(lines.joined(separator: "\n"))
